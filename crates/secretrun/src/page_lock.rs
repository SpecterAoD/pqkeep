//! Lock of a single memory page (`mlock`), released on drop.

/// Page size at run time (not 4 KiB everywhere).
pub(crate) fn page_size() -> usize {
    // SAFETY: Valid sysconf name; no other preconditions.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    // Cannot fail on Linux. A guessed size could unlock a neighbouring secret, so do not go on.
    usize::try_from(size)
        .ok()
        .filter(|size| size.is_power_of_two())
        .unwrap_or_else(|| std::process::abort())
}

/// One locked page. Locks do not nest: the caller keeps at most one per page.
pub(crate) struct PageLock {
    page: usize,
}

impl PageLock {
    /// Locks the page starting at `page`; `None` if the system refuses.
    pub(crate) fn new(page: usize) -> Option<Self> {
        // SAFETY: `mlock` does not access the memory through Rust; an address that is not mapped is reported as an error.
        let result = unsafe { libc::mlock(std::ptr::without_provenance(page), page_size()) };
        // Lazily: a value built on failure would be dropped and unlock the page.
        (result == 0).then(|| Self { page })
    }
}

impl Drop for PageLock {
    fn drop(&mut self) {
        // SAFETY: As for `mlock`.
        let result = unsafe { libc::munlock(std::ptr::without_provenance(self.page), page_size()) };
        if result != 0 {
            // The page was unmapped while it counted as locked, and drop cannot report an error.
            std::process::abort();
        }
    }
}

#[cfg(test)]
#[path = "page_lock_tests.rs"]
mod tests;
