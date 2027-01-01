//! The minimum working set limits how much memory a process may lock, and its default is about 200 KiB. It is raised by
//! what this crate locks and lowered again afterwards. The limit counts for the whole process, so all threads share one
//! record.

use std::io;
use std::sync::{Mutex, MutexGuard, PoisonError};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessWorkingSetSize, SetProcessWorkingSetSize,
};

/// Room for what the process needs besides the locked memory.
const MARGIN: usize = 1 << 20;

/// Smallest and largest working set in bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Limits {
    min: usize,
    max: usize,
}

struct Record {
    /// Bytes locked or about to be locked by this crate.
    reserved: usize,
    /// Limits of the program itself.
    before: Limits,
    /// Limits this crate has set last.
    set: Limits,
}

static RECORD: Mutex<Record> = Mutex::new(Record {
    reserved: 0,
    before: Limits { min: 0, max: 0 },
    set: Limits { min: 0, max: 0 },
});

fn record() -> MutexGuard<'static, Record> {
    RECORD.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Limits that leave room for `reserved` locked bytes.
fn needed(before: Limits, reserved: usize) -> Option<Limits> {
    if reserved == 0 {
        return Some(before);
    }
    let min = before.min.checked_add(reserved)?.checked_add(MARGIN)?;
    let max = before.max.max(min.checked_add(MARGIN)?);
    Some(Limits { min, max })
}

/// Makes room for `len` more locked bytes.
///
/// # Errors
/// The system refuses the size; nothing has changed then.
pub(super) fn reserve(len: usize) -> io::Result<()> {
    let mut record = record();
    let now = current()?;
    // Limits the program has changed meanwhile are its own ones from now on.
    if record.reserved == 0 || now != record.set {
        record.before = now;
    }
    let too_large = || io::Error::from(io::ErrorKind::InvalidInput);
    let reserved = record.reserved.checked_add(len).ok_or_else(too_large)?;
    let needed = needed(record.before, reserved).ok_or_else(too_large)?;
    record.set = apply(Limits {
        min: needed.min,
        max: needed.max.max(now.max),
    })?;
    record.reserved = reserved;
    Ok(())
}

/// Gives back the room for `len` bytes that are no longer locked. Limits that the program has changed meanwhile stay.
pub(super) fn release(len: usize) {
    let mut record = record();
    record.reserved = record.reserved.saturating_sub(len);
    if current().is_ok_and(|now| now == record.set)
        && let Some(needed) = needed(record.before, record.reserved)
        // A failure only leaves the higher limit.
        && let Ok(set) = apply(needed)
    {
        record.set = set;
    }
}

fn current() -> io::Result<Limits> {
    let mut limits = Limits { min: 0, max: 0 };
    // SAFETY: Handle of this process and valid pointers to our own variables.
    let done = unsafe {
        GetProcessWorkingSetSize(
            GetCurrentProcess(),
            &raw mut limits.min,
            &raw mut limits.max,
        )
    };
    if done == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(limits)
}

/// Returns the limits as the system reports them afterwards.
fn apply(limits: Limits) -> io::Result<Limits> {
    // SAFETY: Handle of this process, no pointers.
    if unsafe { SetProcessWorkingSetSize(GetCurrentProcess(), limits.min, limits.max) } == 0 {
        return Err(io::Error::last_os_error());
    }
    current()
}

#[cfg(test)]
#[path = "working_set_windows_tests.rs"]
pub(super) mod tests;
