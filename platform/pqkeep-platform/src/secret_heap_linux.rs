//! DE: Linux: `mmap`-Bereich mit `mlock`, `MADV_DONTDUMP` und `MADV_WIPEONFORK`.
//! EN: Linux: `mmap` region with `mlock`, `MADV_DONTDUMP` and `MADV_WIPEONFORK`.

use super::SecretHeapError;
use std::io;

/// DE: Seitengröße, die jede Zuweisung höchstens als Ausrichtung verlangen darf. EN: Largest alignment a request may have.
pub(super) const MIN_PAGE: usize = 4096;

/// DE: Seitengröße zur Laufzeit (nicht überall 4 KiB). EN: Page size at run time (not 4 KiB everywhere).
pub(super) fn page_size() -> usize {
    // SAFETY: `sysconf` mit einem gültigen Namen hat keine weiteren Vorbedingungen.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size)
        .ok()
        .filter(|s| *s >= MIN_PAGE)
        .unwrap_or(MIN_PAGE)
}

/// DE: Der gesperrte Bereich; wird beim Freigeben entsperrt und freigegeben (`munmap`). EN: The locked region; unlocked and unmapped (`munmap`) on drop.
pub(super) struct Arena {
    base: *mut u8,
    len: usize,
}

impl Arena {
    /// DE: `len` ist ein Vielfaches der Seitengröße. EN: `len` is a multiple of the page size.
    pub(super) fn new(len: usize) -> Result<Self, SecretHeapError> {
        // SAFETY: Anonyme, private Abbildung ohne feste Adresse; das Ergebnis wird auf MAP_FAILED geprüft.
        let map = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if map == libc::MAP_FAILED {
            return Err(SecretHeapError::Map(io::Error::last_os_error()));
        }
        // SAFETY: `map..map + len` ist die eben angelegte Abbildung.
        if unsafe { libc::mlock(map, len) } != 0 {
            let err = io::Error::last_os_error();
            // SAFETY: Die Abbildung gehört uns und wird nicht mehr benutzt.
            unsafe { libc::munmap(map, len) };
            return Err(SecretHeapError::Lock(err));
        }
        // SAFETY: Beide Aufrufe betreffen die eben angelegte Abbildung; ein Fehler gilt als Scheitern (kein Lauf ohne Schutz).
        let hints = unsafe {
            libc::madvise(map, len, libc::MADV_DONTDUMP) == 0
                && libc::madvise(map, len, libc::MADV_WIPEONFORK) == 0
        };
        if !hints {
            let err = io::Error::last_os_error();
            // SAFETY: Die Abbildung gehört uns und wird nicht mehr benutzt.
            unsafe {
                libc::munlock(map, len);
                libc::munmap(map, len);
            }
            return Err(SecretHeapError::Map(err));
        }
        Ok(Self {
            base: map.cast(),
            len,
        })
    }

    pub(super) fn base(&self) -> *mut u8 {
        self.base
    }

    /// DE: Sind die ersten `used` Bytes alle Null? EN: Are the first `used` bytes all zero?
    pub(super) fn is_zero(&self, used: usize) -> bool {
        // SAFETY: `used` liegt im Bereich, der beim Anlegen genullt wurde und gerade von niemandem beschrieben wird.
        unsafe { core::slice::from_raw_parts(self.base, used.min(self.len)) }
            .iter()
            .all(|&b| b == 0)
    }
}

impl Drop for Arena {
    fn drop(&mut self) {
        // SAFETY: Die Abbildung gehört uns und wird nicht mehr benutzt.
        unsafe {
            libc::munlock(self.base.cast(), self.len);
            libc::munmap(self.base.cast(), self.len);
        }
    }
}

/// DE: Schreibt ohne Sperre und ohne Zuweisung auf `stderr` (Fehler werden ignoriert). EN: Writes to `stderr` without lock
/// or allocation (errors are ignored).
pub(super) fn report(message: &[u8]) {
    // SAFETY: `message` ist ein gültiger Puffer; Dateideskriptor 2 ist `stderr`, ein Fehler ist unkritisch.
    unsafe { libc::write(2, message.as_ptr().cast(), message.len()) };
}
