//! Run sensitive calls on their own locked stack and overwrite it completely afterwards (#383). The stack has a
//! guard zone (an overflow ends the process abruptly, not silently), is locked against swapping and excluded from dumps
//! (Linux: `mmap` with `psm::on_stack`, Windows: a fiber). A panic in the call is caught on the
//! foreign stack and re-raised after switching back. Afterwards the registers are cleared (#384, #599); heap memory used by the
//! call is the job of `secret_heap`.

use crate::Error;
use crate::wipe::wipe;

#[cfg(target_os = "linux")]
#[path = "secret_stack_linux.rs"]
mod imp;
#[cfg(windows)]
#[path = "secret_stack_windows.rs"]
mod imp;

/// Smallest and largest permitted stack size in KiB.
pub(crate) const MIN_KIB: usize = 16;
/// Largest permitted stack size in KiB.
pub(crate) const MAX_KIB: usize = 8 * 1024;

/// Measurements of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Probe {
    /// Stack depth used in bytes (measured with a pattern).
    pub high_water: usize,
    /// The whole stack was zero after wiping.
    #[cfg(test)]
    pub clean: bool,
    /// A fresh stack was created.
    #[cfg(test)]
    pub fresh: bool,
}

/// Checks the size and returns bytes (page rounded).
pub(crate) fn size_bytes(size_kib: usize, page: usize) -> Result<usize, Error> {
    if !(MIN_KIB..=MAX_KIB).contains(&size_kib) {
        return Err(Error::Size);
    }
    Ok((size_kib * 1024).div_ceil(page) * page)
}

/// Clears the registers on exit (also on panic).
struct ClearRegisters;

impl Drop for ClearRegisters {
    fn drop(&mut self) {
        crate::clear_regs::clear_registers();
    }
}

/// Runs `f` on the secret stack; `mlock` permits weaker memory. A panic in `f` is re-raised.
///
/// # Errors
/// [`Error`], without running `f`.
pub(crate) fn run<R>(size_kib: usize, mlock: bool, f: impl FnOnce() -> R) -> Result<R, Error> {
    let _regs = ClearRegisters;
    imp::run(size_kib, mlock, f, false).map(|(value, _)| value)
}

/// Like [`run`] plus measurements (pre-fills the stack with a pattern).
///
/// # Errors
/// [`Error`], without running `f`.
pub(crate) fn run_probed<R>(
    size_kib: usize,
    mlock: bool,
    f: impl FnOnce() -> R,
) -> Result<(R, Probe), Error> {
    let _regs = ClearRegisters;
    imp::run(size_kib, mlock, f, true)
}

#[cfg(test)]
#[path = "secret_stack_tests.rs"]
pub(crate) mod tests;
