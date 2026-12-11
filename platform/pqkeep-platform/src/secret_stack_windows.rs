//! DE: Windows: Fiber mit eingeblendetem, gesperrtem Stack (`CreateFiberEx`, `VirtualLock`); nach dem Lauf wird der
//! Stack vom aufrufenden Thread aus überschrieben, bevor der Fiber gelöscht wird.
//! EN: Windows: fiber with a committed, locked stack (`CreateFiberEx`, `VirtualLock`); after the run the stack is
//! overwritten from the calling thread before the fiber is deleted.

use super::{Probe, SecretStackError, size_bytes, wipe};
use core::ffi::c_void;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use windows_sys::Win32::System::Memory::VirtualUnlock;
use windows_sys::Win32::System::Threading::{
    ConvertFiberToThread, ConvertThreadToFiber, CreateFiberEx, DeleteFiber, GetCurrentProcess,
    GetProcessWorkingSetSize, IsThreadAFiber, SetProcessWorkingSetSize, SwitchToFiber,
};

const CANARY: u8 = 0xA5;
const TOP_MARGIN: usize = 256;

struct Ctx<'a> {
    call: &'a mut dyn FnMut(),
    caller: *mut c_void,
    size: usize,
    page: usize,
    probe: bool,
    low: usize,
    high: usize,
    setup_error: Option<SecretStackError>,
}

/// SAFETY-Vorbedingung: `param` zeigt auf ein lebendes `Ctx`, das erst nach dem Zurückwechseln freigegeben wird.
unsafe extern "system" fn entry(param: *mut c_void) {
    // SAFETY: Siehe Vorbedingung; der Aufrufer wartet im `SwitchToFiber` und benutzt `ctx` solange nicht.
    let ctx = unsafe { &mut *param.cast::<Ctx<'_>>() };
    if let Err(err) = prepare(ctx) {
        ctx.setup_error = Some(err);
    } else {
        let marker = 0u8;
        let top = (std::hint::black_box(&raw const marker) as usize).saturating_sub(TOP_MARGIN);
        if top <= ctx.low {
            ctx.setup_error = Some(invalid_layout());
        } else if ctx.probe {
            // SAFETY: `low..top` liegt im gesperrten Fiber-Stack unterhalb der aktuellen Rahmen.
            unsafe { core::ptr::write_bytes(ctx.low as *mut u8, CANARY, top - ctx.low) };
        }
        if ctx.setup_error.is_none() {
            (ctx.call)();
        }
    }
    loop {
        // SAFETY: `caller` ist der Fiber des aufrufenden Threads; wir kehren nie zurück (Rückkehr beendete den Thread).
        unsafe { SwitchToFiber(ctx.caller) };
    }
}

#[path = "secret_stack_windows_memory.rs"]
mod memory;
use memory::{invalid_layout, page_size, prepare};

/// DE: Hebt den Mindest-Arbeitssatz an, damit `VirtualLock` für `bytes` gelingt (auch vom Heap-Bereich genutzt).
/// EN: Raises the minimum working set so that `VirtualLock` succeeds for `bytes` (also used by the heap region).
pub(crate) fn raise_working_set(bytes: usize) -> Result<(), io::Error> {
    let (mut min, mut max) = (0usize, 0usize);
    // SAFETY: Beide Zeiger zeigen auf gültige lokale Variablen, das Handle ist der eigene Prozess.
    if unsafe { GetProcessWorkingSetSize(GetCurrentProcess(), &raw mut min, &raw mut max) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let need = bytes
        .checked_add(1 << 20)
        .ok_or_else(|| io::Error::other("working set overflow"))?;
    if min >= need {
        return Ok(());
    }
    let new_min = min
        .checked_add(need)
        .ok_or_else(|| io::Error::other("working set overflow"))?;
    let new_max = min
        .checked_add(need.saturating_mul(2))
        .ok_or_else(|| io::Error::other("working set overflow"))?;
    // SAFETY: Our own process handle; the requested limits have been checked for overflow.
    if unsafe { SetProcessWorkingSetSize(GetCurrentProcess(), new_min, max.max(new_max)) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn begin(size_kib: usize) -> Result<(usize, usize, usize, *mut c_void), SecretStackError> {
    let page = page_size()?;
    let size = size_bytes(size_kib, page)?;
    // SAFETY: Reine Abfrage des aktuellen Threads.
    if unsafe { IsThreadAFiber() } != 0 {
        return Err(SecretStackError::Unsupported);
    }
    let reserve = size.checked_add(page).ok_or(SecretStackError::Size)?;
    raise_working_set(reserve).map_err(SecretStackError::Lock)?;
    // SAFETY: Wandelt den aktuellen Thread in einen Fiber; wird unten mit `ConvertFiberToThread` zurückgenommen.
    let caller = unsafe { ConvertThreadToFiber(core::ptr::null()) };
    if caller.is_null() {
        return Err(SecretStackError::Map(io::Error::last_os_error()));
    }
    Ok((page, size, reserve, caller))
}

pub(super) fn run<R>(
    size_kib: usize,
    f: impl FnOnce() -> R,
    probe: bool,
) -> Result<(R, Option<Probe>), SecretStackError> {
    let (page, size, reserve, caller) = begin(size_kib)?;
    let mut slot: Option<std::thread::Result<R>> = None;
    let mut job = Some(f);
    let mut call = || {
        if let Some(job) = job.take() {
            slot = Some(catch_unwind(AssertUnwindSafe(job)));
        }
    };
    let mut ctx = Ctx {
        call: &mut call,
        caller,
        size,
        page,
        probe,
        low: 0,
        high: 0,
        setup_error: None,
    };
    // SAFETY: `entry` erhält einen Zeiger auf `ctx`, der bis nach dem Zurückwechseln lebt; Größe geprüft.
    let fiber = unsafe {
        CreateFiberEx(
            reserve,
            reserve,
            0,
            Some(entry),
            (&raw mut ctx).cast::<c_void>(),
        )
    };
    if fiber.is_null() {
        let err = io::Error::last_os_error();
        // SAFETY: Wir haben den Thread selbst umgewandelt.
        if unsafe { ConvertFiberToThread() } == 0 {
            std::process::abort();
        }
        return Err(SecretStackError::Map(err));
    }
    // SAFETY: `fiber` ist gültig; der Fiber wechselt am Ende mit `SwitchToFiber(caller)` zurück.
    unsafe { SwitchToFiber(fiber) };
    let measured = finish(&ctx);
    // SAFETY: Der Fiber ist ausgesetzt und wird nie fortgesetzt; danach wird der Thread zurückgewandelt.
    unsafe { DeleteFiber(fiber) };
    // SAFETY: We converted this thread to a fiber above; restoration must succeed.
    if unsafe { ConvertFiberToThread() } == 0 {
        std::process::abort();
    }
    if let Some(err) = ctx.setup_error.take() {
        return Err(err);
    }
    drop(ctx);
    match slot.take() {
        Some(Ok(value)) => Ok((value, probe.then_some(measured))),
        Some(Err(payload)) => resume_unwind(payload),
        None => Err(SecretStackError::Unsupported),
    }
}

/// DE: Misst (bei Probe), überschreibt den ganzen Fiber-Stack vom aufrufenden Thread aus und gibt ihn frei.
/// EN: Measures (probe), overwrites the whole fiber stack from the calling thread and unlocks it.
fn finish(ctx: &Ctx<'_>) -> Probe {
    if ctx.high == 0 {
        return Probe {
            high_water: 0,
            clean: true,
            stack_kib: ctx.size / 1024,
            fresh: true,
        };
    }
    let len = (ctx.high - ctx.low) & !7;
    let start = ctx.low as *mut u8;
    let high_water = if ctx.probe && ctx.setup_error.is_none() {
        let changed = (0..len).find(|&at| {
            // SAFETY: Eigener, vollständig mit Canary beschriebener und derzeit ausgesetzter Fiber-Stack.
            unsafe { core::ptr::read_volatile(start.add(at)) != CANARY }
        });
        len - changed.unwrap_or(len)
    } else {
        0
    };
    // SAFETY: Wie oben; 8-Byte-Ausrichtung ist durch Seitenausrichtung des Stacks gegeben.
    unsafe { wipe(start, len) };
    let clean = (0..len).all(|at| {
        // SAFETY: Der eigene Bereich wurde unmittelbar zuvor vollständig genullt.
        unsafe { core::ptr::read_volatile(start.add(at)) == 0 }
    });
    // SAFETY: Gleicher Bereich wie bei `VirtualLock`.
    if unsafe { VirtualUnlock(ctx.low as *const c_void, ctx.high - ctx.low) } == 0 {
        std::process::abort();
    }
    Probe {
        high_water,
        clean,
        stack_kib: ctx.size / 1024,
        fresh: true,
    }
}

#[cfg(test)]
#[path = "secret_stack_windows_tests.rs"]
mod tests;
