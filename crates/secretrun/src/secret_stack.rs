//! Run sensitive calls on their own locked stack and overwrite it completely afterwards (#383). The stack has a
//! guard page (an overflow ends the process abruptly, not silently), is locked against swapping and excluded from dumps
//! (`mmap` with `psm::on_stack`). A panic in the call is caught on the
//! foreign stack and re-raised after switching back. Afterwards the vector registers are cleared (#384); heap memory used by the
//! call is the job of `secret_heap`.

use crate::Error;

#[path = "secret_stack_linux.rs"]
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

/// Overwrites the range completely (volatile, not optimised away).
///
/// # Safety
/// `start..start + len` must be writable memory owned by the caller; `start` is 8-byte aligned and `len` a
/// multiple of 8.
pub(crate) unsafe fn wipe(start: *mut u8, len: usize) {
    // The precondition guarantees 8-byte alignment.
    #[allow(clippy::cast_ptr_alignment)]
    let words = start.cast::<u64>();
    for i in 0..len / 8 {
        // SAFETY: By precondition, word `i` lies in the writable, aligned region.
        unsafe { core::ptr::write_volatile(words.add(i), 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Clears the vector registers on exit (also on panic).
struct ClearRegisters;

impl Drop for ClearRegisters {
    fn drop(&mut self) {
        crate::clear_regs::clear_vector_registers();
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
