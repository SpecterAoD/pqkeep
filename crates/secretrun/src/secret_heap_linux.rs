//! Linux: region from `memfd_secret` (#480, see `secretmem_linux`).

use crate::Error;
use std::io;

/// Largest alignment a request may have.
pub(super) const MIN_PAGE: usize = 4096;

#[cfg(test)]
std::thread_local! {
    static FAKE_PAGE_SIZE: std::cell::Cell<Option<libc::c_long>> = const { std::cell::Cell::new(None) };
}

fn query_page_size() -> libc::c_long {
    #[cfg(test)]
    if let Some(size) = FAKE_PAGE_SIZE.get() {
        // SAFETY: Deterministic test-only answer on this thread.
        unsafe { *libc::__errno_location() = libc::EINVAL };
        return size;
    }
    // SAFETY: Valid sysconf name; no other preconditions.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) }
}

/// Page size at run time (not 4 KiB everywhere).
pub(crate) fn page_size() -> Result<usize, Error> {
    let size = query_page_size();
    let error = (size <= 0).then(io::Error::last_os_error);
    usize::try_from(size)
        .ok()
        .filter(|s| *s >= MIN_PAGE && s.is_power_of_two())
        .ok_or_else(|| Error::Map(error.unwrap_or_else(|| io::Error::other("invalid page size"))))
}

/// The secret region; unmapped (`munmap`) on drop.
pub(super) struct Arena {
    base: *mut u8,
    len: usize,
}

impl Arena {
    /// `len` is a multiple of the page size.
    pub(super) fn new(len: usize, mlock: bool) -> Result<Self, Error> {
        let (base, _) = crate::secretmem_linux::map(len, None, mlock).map_err(Error::mapping)?;
        Ok(Self { base, len })
    }

    pub(super) fn base(&self) -> *mut u8 {
        self.base
    }

    /// Are the first `used` bytes all zero?
    #[cfg(test)]
    pub(super) fn is_zero(&self, used: usize) -> bool {
        (0..used.min(self.len)).all(|at| {
            // SAFETY: Our own, fully zeroed region; no other thread writes to it.
            unsafe { core::ptr::read_volatile(self.base.add(at)) == 0 }
        })
    }
}

impl Drop for Arena {
    fn drop(&mut self) {
        crate::secretmem_linux::unmap(self.base, self.len);
    }
}

/// Writes to `stderr` without lock
/// or allocation (errors are ignored).
pub(super) fn report(message: &[u8]) {
    // SAFETY: `message` is a valid buffer; file descriptor 2 is `stderr`, a failure is not critical.
    unsafe { libc::write(2, message.as_ptr().cast(), message.len()) };
}

#[cfg(test)]
#[path = "secret_heap_linux_tests.rs"]
mod tests;
