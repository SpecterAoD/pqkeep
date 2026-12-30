//! Linux: stack from `memfd_secret` (#480) behind a guard zone, switch via `psm::on_stack`, per-thread pool.
//! Signal handlers get a second one like it.

use super::{Probe, size_bytes, wipe};
use crate::Error;
use crate::secret_heap::page_size;
use std::cell::RefCell;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::thread::LocalKey;

#[path = "signal_stack_linux.rs"]
mod signals;

const CANARY: u8 = 0xA5;

/// Inaccessible bytes below the stack, a multiple of every page size. Code without stack probes (C, assembly) can
/// skip a single page with one large frame. Linux keeps 256 pages free below the main stack, also 1 MiB with 4 KiB pages.
const GUARD: usize = 1 << 20;

struct Stack {
    map: *mut u8,
    usable: usize,
    pid: libc::pid_t,
    /// Weaker memory (`mlock`).
    weaker: bool,
}

impl Stack {
    fn new(usable: usize, mlock: bool) -> Result<Self, Error> {
        let total = GUARD + usable;
        // SAFETY: Reservation without access rights and without a fixed address; the result is checked for MAP_FAILED.
        let map = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                total,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if map == libc::MAP_FAILED {
            return Err(Error::Map(io::Error::last_os_error()));
        }
        let map = map.cast::<u8>();
        // The start stays the guard zone (PROT_NONE); behind it the usable part from memfd_secret.
        // SAFETY: The usable part lies entirely in the mapping just reserved, behind the guard zone.
        let usable_base = unsafe { map.add(GUARD) };
        let weaker = match crate::secretmem_linux::map(usable, Some(usable_base), mlock) {
            Ok((_, weaker)) => weaker,
            Err(err) => {
                release(map, total);
                return Err(Error::mapping(err));
            }
        };
        // SAFETY: getpid has no failure mode on Linux.
        let pid = unsafe { libc::getpid() };
        Ok(Self {
            map,
            usable,
            pid,
            weaker,
        })
    }

    /// Does the pooled stack fit? Weaker memory only if this call permits it.
    fn reusable(&self, usable: usize, pid: libc::pid_t, mlock: bool) -> bool {
        self.usable >= usable && self.pid == pid && (!self.weaker || mlock)
    }

    fn base(&self) -> *mut u8 {
        // SAFETY: The guard zone is at the start of the mapping, the usable part begins behind it.
        unsafe { self.map.add(GUARD) }
    }

    fn wipe(&mut self) {
        // SAFETY: The usable part is ours, is page-aligned and nothing is currently running on it as a stack.
        unsafe { wipe(self.base(), self.usable) };
    }

    fn fill_canary(&mut self) {
        // SAFETY: The usable part is ours and not in use right now.
        unsafe { core::ptr::write_bytes(self.base(), CANARY, self.usable) };
    }

    /// Depth from the top to the first changed byte.
    fn high_water(&self) -> usize {
        let changed = (0..self.usable).find(|&at| {
            // SAFETY: Our own stack, completely filled with the canary and currently suspended.
            unsafe { core::ptr::read_volatile(self.base().add(at)) != CANARY }
        });
        self.usable - changed.unwrap_or(self.usable)
    }

    #[cfg(test)]
    fn is_clean(&self) -> bool {
        (0..self.usable).all(|at| {
            // SAFETY: Our own stack was completely zeroed immediately before.
            unsafe { core::ptr::read_volatile(self.base().add(at)) == 0 }
        })
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        // After `fork` the usable part is absent in the child (MADV_DONTFORK). Unrelated memory may live there
        // by now: wipe nothing and release only the inherited guard zone.
        // SAFETY: getpid has no failure mode on Linux.
        if self.pid == unsafe { libc::getpid() } {
            self.wipe();
            release(self.map, GUARD + self.usable);
        } else {
            release(self.map, GUARD);
        }
    }
}

/// Release after wiping or before private use (guard zone and usable part); failure aborts the process.
fn release(map: *mut u8, total: usize) {
    crate::secretmem_linux::unmap(map, total);
}

type Pool = LocalKey<RefCell<Option<Stack>>>;

std::thread_local! {
    static POOL: RefCell<Option<Stack>> = const { RefCell::new(None) };
    /// For signal handlers, see [`signals`].
    static SIGNAL_POOL: RefCell<Option<Stack>> = const { RefCell::new(None) };
}

/// The pooled stack if it fits, otherwise a new one.
fn take(pool: &'static Pool, usable: usize, mlock: bool) -> Result<(Stack, bool), Error> {
    // SAFETY: getpid has no failure mode on Linux. The mapping is not inherited across fork (MADV_DONTFORK).
    let pid = unsafe { libc::getpid() };
    // While the thread ends, the pool may be gone: then a fresh stack, released by `give_back`.
    let pooled = pool.try_with(|pool| pool.borrow_mut().take());
    // An unsuitable stack is released before the new one takes quota.
    let pooled = pooled
        .ok()
        .flatten()
        .filter(|stack| stack.reusable(usable, pid, mlock));
    match pooled {
        Some(stack) => Ok((stack, false)),
        None => Ok((Stack::new(usable, mlock)?, true)),
    }
}

fn give_back(pool: &'static Pool, stack: Stack) {
    let _ = pool.try_with(|pool| *pool.borrow_mut() = Some(stack));
}

/// A stack for signal handlers as large as the program's, if the thread has one.
fn signal_stack(page: usize, mlock: bool) -> Result<Option<(Stack, libc::stack_t)>, Error> {
    let Some(program) = signals::current().map_err(Error::Map)? else {
        return Ok(None);
    };
    let size = program.ss_size.checked_next_multiple_of(page);
    let size = size.ok_or(Error::Size)?;
    Ok(Some((take(&SIGNAL_POOL, size, mlock)?.0, program)))
}

pub(super) fn run<R>(
    size_kib: usize,
    mlock: bool,
    f: impl FnOnce() -> R,
    probe: bool,
) -> Result<(R, Probe), Error> {
    let page = page_size()?;
    let usable = size_bytes(size_kib, page)?;
    let mut signal = signal_stack(page, mlock)?;
    #[cfg_attr(not(test), allow(unused_variables))]
    let (mut stack, fresh) = take(&POOL, usable, mlock)?;
    if probe {
        stack.fill_canary();
    }
    let mut replaced = match &signal {
        Some((own, program)) => {
            Some(signals::Replaced::new(own.base(), own.usable, *program).map_err(Error::Map)?)
        }
        None => None,
    };
    // SAFETY: `base..base + usable` is our locked, sufficiently large stack with a guard zone and belongs to
    // nobody else; `on_stack` switches only for the duration of the call, a panic is caught inside. The stack in `signal`
    // is ours in the same way and lives longer than `replaced`.
    let outcome = unsafe {
        psm::on_stack(stack.base(), stack.usable, || {
            if let Some(replaced) = &mut replaced {
                replaced.enter()?;
            }
            let outcome = catch_unwind(AssertUnwindSafe(f));
            // Before leaving this stack: a signal during the wipe saves the registers on the normal one.
            crate::clear_regs::clear_registers();
            if let Some(replaced) = &mut replaced {
                replaced.leave();
            }
            Ok(outcome)
        })
    };
    drop(replaced);
    let high_water = if probe { stack.high_water() } else { 0 };
    stack.wipe();
    let probe = Probe {
        high_water,
        #[cfg(test)]
        clean: stack.is_clean(),
        #[cfg(test)]
        fresh,
    };
    give_back(&POOL, stack);
    if let Some((mut own, _)) = signal.take() {
        own.wipe();
        give_back(&SIGNAL_POOL, own);
    }
    let outcome = outcome.map_err(Error::Map)?;
    match outcome {
        Ok(value) => Ok((value, probe)),
        Err(payload) => resume_unwind(payload),
    }
}

#[cfg(test)]
#[path = "secret_stack_linux_tests.rs"]
mod tests;
