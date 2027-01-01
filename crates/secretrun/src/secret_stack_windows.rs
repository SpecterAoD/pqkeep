//! Windows: the stack of a fiber, created for each call and released afterwards. Before the call it locks its memory and
//! takes away everything below, so that an overflow ends the process.
//!
//! A fiber cannot be kept for the next call: its own frame lies on the stack that is wiped.

use super::{Probe, size_bytes, wipe};
use crate::Error;
use crate::secret_heap::page_size;
use crate::secretmem_windows::{release, reserve, unlock};
use core::ffi::c_void;
use std::hint::black_box;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use windows_sys::Win32::System::Memory::{MEM_DECOMMIT, VirtualFree, VirtualLock};
use windows_sys::Win32::System::Threading::{
    ConvertFiberToThread, ConvertThreadToFiberEx, CreateFiberEx, DeleteFiber,
    GetCurrentThreadStackLimits, IsThreadAFiber, SwitchToFiber,
};

const CANARY: u8 = 0xA5;

/// Inaccessible bytes below the stack. Code without stack probes (C, assembly) can skip a single page with one large
/// frame. As on Linux.
const GUARD: usize = 1 << 20;

/// The fiber keeps the floating-point control words of the thread.
const FLOAT_SWITCH: u32 = 1;

/// What the calling code and the fiber share.
struct Shared {
    caller: *mut c_void,
    usable: usize,
    probe: bool,
    /// Lowest usable address once the stack is ready, otherwise the reason.
    start: Result<*mut u8, Error>,
    job: unsafe fn(*mut c_void),
    data: *mut c_void,
}

/// Runs on the new stack, once.
unsafe extern "system" fn entry(shared: *mut c_void) {
    // SAFETY: `run` passes its `Shared` and does not touch it until the switch back.
    let shared = unsafe { &mut *shared.cast::<Shared>() };
    shared.start = prepare(shared.usable);
    if let Ok(start) = shared.start {
        if shared.probe {
            fill_canary(start);
        }
        // SAFETY: `job` fits `data` (see `run`). The compiler must not see through the pointer: inlined here, the call could
        // leave secrets in registers that the switch stores outside this stack.
        unsafe { black_box(shared.job)(shared.data) };
        // Before leaving this stack: an exception during the wipe saves the registers on the normal one.
        crate::clear_regs::clear_registers();
    }
    // SAFETY: `caller` is the fiber that switched here and waits for this.
    unsafe { SwitchToFiber(shared.caller) };
    // Nobody switches here again, and returning would end the thread.
    std::process::abort();
}

/// Locks the upper `usable` bytes of the current stack and makes everything below inaccessible, also the pages with which
/// a stack grows. Returns the lowest usable address.
fn prepare(usable: usize) -> Result<*mut u8, Error> {
    let (mut low, mut high) = (0, 0);
    // SAFETY: Valid pointers to our own variables.
    unsafe { GetCurrentThreadStackLimits(&raw mut low, &raw mut high) };
    let start = high - usable;
    // SAFETY: Stack memory of this fiber below the part that was committed for use.
    if unsafe { VirtualFree(low as *mut c_void, start - low, MEM_DECOMMIT) } == 0 {
        return Err(Error::Map(io::Error::last_os_error()));
    }
    // SAFETY: The committed part of our own stack.
    if unsafe { VirtualLock(start as *const c_void, usable) } == 0 {
        return Err(Error::Lock(io::Error::last_os_error()));
    }
    Ok(start as *mut u8)
}

/// Fills the unused part. Not the last 2 KiB below this frame, where the call of the filling function itself lies.
#[inline(never)]
fn fill_canary(start: *mut u8) {
    let local = 0u8;
    let free = (&raw const local).addr() - start.addr() - 2048;
    // SAFETY: Unused part of our own stack, see above.
    unsafe { core::ptr::write_bytes(start, CANARY, free) };
}

/// Depth from the top to the first changed byte.
fn high_water(start: *const u8, usable: usize) -> usize {
    let changed = (0..usable).find(|&at| {
        // SAFETY: Inside the suspended stack.
        unsafe { core::ptr::read_volatile(start.add(at)) != CANARY }
    });
    usable - changed.unwrap_or(usable)
}

#[cfg(test)]
fn is_clean(start: *const u8, usable: usize) -> bool {
    (0..usable).all(|at| {
        // SAFETY: Inside the suspended stack.
        unsafe { core::ptr::read_volatile(start.add(at)) == 0 }
    })
}

/// The thread as a fiber; becomes an ordinary thread again when dropped, unless it already was a fiber.
struct Caller {
    fiber: *mut c_void,
    converted: bool,
}

impl Caller {
    fn enter() -> Result<Self, Error> {
        // SAFETY: No preconditions.
        if unsafe { IsThreadAFiber() } != 0 {
            let fiber = current_fiber();
            return Ok(Self {
                fiber,
                converted: false,
            });
        }
        keep_destructors();
        // SAFETY: The thread is no fiber yet.
        let fiber = unsafe { ConvertThreadToFiberEx(core::ptr::null(), FLOAT_SWITCH) };
        if fiber.is_null() {
            return Err(Error::Map(io::Error::last_os_error()));
        }
        Ok(Self {
            fiber,
            converted: true,
        })
    }
}

impl Drop for Caller {
    fn drop(&mut self) {
        // SAFETY: `enter` converted this thread, and it runs on its own stack again.
        if self.converted && unsafe { ConvertFiberToThread() } == 0 {
            std::process::abort();
        }
    }
}

/// The running fiber; `GetCurrentFiber` exists only as a macro of the C headers.
fn current_fiber() -> *mut c_void {
    let fiber;
    // SAFETY: Reads `FiberData` of the thread information block, which is valid in a fiber.
    unsafe {
        core::arch::asm!("mov {}, gs:[0x20]", out(reg) fiber, options(nostack, readonly, preserves_flags));
    }
    fiber
}

/// The standard library registers the destructors of a thread's variables with the first such variable, but not in a fiber:
/// then they would never run. So this thread gets one before.
fn keep_destructors() {
    struct Variable;
    impl Drop for Variable {
        fn drop(&mut self) {}
    }
    std::thread_local!(static FIRST: Variable = const { Variable });
    // Fails only while the thread ends, when they are already running.
    let _ = FIRST.try_with(|_| ());
}

/// `f` and its result, for [`call`].
struct Job<F, R> {
    f: Option<F>,
    outcome: Option<std::thread::Result<R>>,
}

/// # Safety
/// `data` must point to a `Job<F, R>` that nobody else uses.
unsafe fn call<F: FnOnce() -> R, R>(data: *mut c_void) {
    // SAFETY: By precondition.
    let job = unsafe { &mut *data.cast::<Job<F, R>>() };
    if let Some(f) = job.f.take() {
        job.outcome = Some(catch_unwind(AssertUnwindSafe(f)));
    }
}

pub(super) fn run<R>(
    size_kib: usize,
    mlock: bool,
    f: impl FnOnce() -> R,
    probe: bool,
) -> Result<(R, Probe), Error> {
    let usable = size_bytes(size_kib, page_size()?)?;
    reserve(usable, mlock).map_err(Error::mapping)?;
    let result = on_fiber(usable, f, probe);
    release(usable);
    match result? {
        (Ok(value), probe) => Ok((value, probe)),
        (Err(payload), _) => resume_unwind(payload),
    }
}

/// Runs `f` on a new stack and releases it wiped. There must be room to lock it.
fn on_fiber<F: FnOnce() -> R, R>(
    usable: usize,
    f: F,
    probe: bool,
) -> Result<(std::thread::Result<R>, Probe), Error> {
    let caller = Caller::enter()?;
    let mut job = Job {
        f: Some(f),
        outcome: None,
    };
    let mut shared = Shared {
        caller: caller.fiber,
        usable,
        probe,
        start: Err(Error::Size),
        job: call::<F, R>,
        data: (&raw mut job).cast(),
    };
    let shared = &raw mut shared;
    // SAFETY: `entry` has the required form; `shared` outlives the fiber.
    let fiber = unsafe {
        CreateFiberEx(
            usable,
            usable + GUARD,
            FLOAT_SWITCH,
            Some(entry),
            shared.cast(),
        )
    };
    if fiber.is_null() {
        return Err(Error::Map(io::Error::last_os_error()));
    }
    // SAFETY: The thread is a fiber and `fiber` a new one. It switches back here exactly once; a panic is caught inside.
    unsafe { SwitchToFiber(fiber) };
    // SAFETY: The fiber is suspended for good and no longer uses `shared`.
    let start = unsafe { core::ptr::replace(&raw mut (*shared).start, Err(Error::Size)) };
    let measured = start.map(|start| {
        let high_water = if probe { high_water(start, usable) } else { 0 };
        // SAFETY: Our own page-aligned stack memory, on which nothing runs any more.
        unsafe { wipe(start, usable) };
        let probe = Probe {
            high_water,
            #[cfg(test)]
            clean: is_clean(start, usable),
            #[cfg(test)]
            fresh: true,
        };
        unlock(start, usable);
        probe
    });
    // SAFETY: The fiber is suspended, and nobody switches to it again.
    unsafe { DeleteFiber(fiber) };
    let measured = measured?;
    // `start` exists, so the job has run.
    let outcome = job.outcome.ok_or(Error::Size)?;
    Ok((outcome, measured))
}

#[cfg(test)]
#[path = "secret_stack_windows_tests.rs"]
mod tests;
