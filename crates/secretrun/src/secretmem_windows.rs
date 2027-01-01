//! Locked memory (`VirtualAlloc` and `VirtualLock`). Windows has nothing like `memfd_secret`: other processes with enough
//! rights can read it. So it exists only with the permission for weaker memory.

use std::io;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualLock,
    VirtualUnlock,
};

#[path = "working_set_windows.rs"]
mod working_set;
pub(crate) use working_set::release;

/// New zeroed and locked memory of `len` bytes (multiple of the page size).
///
/// # Errors
/// Without the permission `mlock`, or if a step fails; nothing is left behind.
pub(crate) fn allocate(len: usize, mlock: bool) -> io::Result<*mut u8> {
    reserve(len, mlock)?;
    // SAFETY: New private memory without a fixed address; the result is checked for null.
    let base = unsafe {
        VirtualAlloc(
            core::ptr::null(),
            len,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        )
    };
    if base.is_null() {
        let error = io::Error::last_os_error();
        release(len);
        return Err(error);
    }
    // SAFETY: The memory just allocated is ours and `len` bytes long.
    if unsafe { VirtualLock(base, len) } == 0 {
        let error = io::Error::last_os_error();
        free(base.cast());
        release(len);
        return Err(not_locked(&error));
    }
    Ok(base.cast())
}

/// Makes room for `len` more locked bytes; `release` gives it back.
///
/// # Errors
/// Without the permission `mlock`, or if the system refuses the size.
pub(crate) fn reserve(len: usize, mlock: bool) -> io::Result<()> {
    if !mlock {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows only has weaker memory, which needs permission (allow_mlock)",
        ));
    }
    working_set::reserve(len).map_err(|error| not_locked(&error))
}

/// `OutOfMemory` becomes `Error::Lock`.
fn not_locked(cause: &io::Error) -> io::Error {
    io::Error::new(
        io::ErrorKind::OutOfMemory,
        format!("working set too small: {cause}"),
    )
}

/// Releases the memory; aborts if that fails or if it was no longer locked.
pub(crate) fn unmap(base: *mut u8, len: usize) {
    unlock(base, len);
    free(base);
    release(len);
}

/// Ends the lock; aborts if there was none.
pub(crate) fn unlock(base: *mut u8, len: usize) {
    // SAFETY: The caller owns the memory, and nothing uses it any more.
    if unsafe { VirtualUnlock(base.cast(), len) } == 0 {
        std::process::abort();
    }
}

fn free(base: *mut u8) {
    // SAFETY: As in `unmap`; `MEM_RELEASE` takes the whole allocation and size 0.
    if unsafe { VirtualFree(base.cast(), 0, MEM_RELEASE) } == 0 {
        std::process::abort();
    }
}

/// Windows has no `fork`: memory always belongs to the process that uses it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Owner;

impl Owner {
    pub(crate) fn current() -> Self {
        Self
    }
}

#[cfg(test)]
#[path = "secretmem_windows_tests.rs"]
pub(crate) mod tests;
