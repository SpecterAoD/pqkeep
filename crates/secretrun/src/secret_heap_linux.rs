//! DE: Linux: Bereich aus `memfd_secret` (#480, siehe `secretmem_linux`).
//! EN: Linux: region from `memfd_secret` (#480, see `secretmem_linux`).

use super::SecretHeapError;
use std::io;

/// DE: Seitengröße, die jede Zuweisung höchstens als Ausrichtung verlangen darf. EN: Largest alignment a request may have.
pub(super) const MIN_PAGE: usize = 4096;

#[cfg(test)]
std::thread_local! {
    static DENY_PAGE_SIZE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn query_page_size() -> libc::c_long {
    #[cfg(test)]
    if DENY_PAGE_SIZE.with(std::cell::Cell::get) {
        // SAFETY: Deterministic test-only denial on this thread.
        unsafe { *libc::__errno_location() = libc::EINVAL };
        return -1;
    }
    // SAFETY: Valid sysconf name; no other preconditions.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) }
}

/// DE: Seitengröße zur Laufzeit (nicht überall 4 KiB). EN: Page size at run time (not 4 KiB everywhere).
pub(super) fn page_size() -> Result<usize, SecretHeapError> {
    let size = query_page_size();
    let error = (size <= 0).then(io::Error::last_os_error);
    usize::try_from(size)
        .ok()
        .filter(|s| *s >= MIN_PAGE && s.is_power_of_two())
        .ok_or_else(|| {
            SecretHeapError::Map(error.unwrap_or_else(|| io::Error::other("invalid page size")))
        })
}

/// DE: Der Geheimbereich; wird beim Freigeben gelöst (`munmap`). EN: The secret region; unmapped (`munmap`) on drop.
pub(super) struct Arena {
    base: *mut u8,
    len: usize,
}

impl Arena {
    /// DE: `len` ist ein Vielfaches der Seitengröße. EN: `len` is a multiple of the page size.
    pub(super) fn new(len: usize) -> Result<Self, SecretHeapError> {
        let base = crate::secretmem_linux::map(len, None).map_err(|e| {
            if e.kind() == io::ErrorKind::OutOfMemory {
                SecretHeapError::Lock(e)
            } else {
                SecretHeapError::Map(e)
            }
        })?;
        Ok(Self { base, len })
    }

    pub(super) fn base(&self) -> *mut u8 {
        self.base
    }

    /// DE: Sind die ersten `used` Bytes alle Null? EN: Are the first `used` bytes all zero?
    pub(super) fn is_zero(&self, used: usize) -> bool {
        (0..used.min(self.len)).all(|at| {
            // SAFETY: Eigener, vollständig genullter Bereich; kein anderer Thread beschreibt ihn.
            unsafe { core::ptr::read_volatile(self.base.add(at)) == 0 }
        })
    }
}

impl Drop for Arena {
    fn drop(&mut self) {
        crate::secretmem_linux::unmap(self.base, self.len);
    }
}

/// DE: Schreibt ohne Sperre und ohne Zuweisung auf `stderr` (Fehler werden ignoriert). EN: Writes to `stderr` without lock
/// or allocation (errors are ignored).
pub(super) fn report(message: &[u8]) {
    // SAFETY: `message` ist ein gültiger Puffer; Dateideskriptor 2 ist `stderr`, ein Fehler ist unkritisch.
    unsafe { libc::write(2, message.as_ptr().cast(), message.len()) };
}

#[cfg(test)]
#[path = "secret_heap_linux_tests.rs"]
mod tests;
