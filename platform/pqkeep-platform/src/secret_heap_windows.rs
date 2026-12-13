//! DE: Windows: `VirtualAlloc`-Bereich mit `VirtualLock` (Sperrkontingent vorher reserviert, #456).
//! EN: Windows: `VirtualAlloc` region with `VirtualLock` (lock quota reserved beforehand, #456).

use super::SecretHeapError;
use crate::working_set::{Quota, reserve};
use core::ffi::c_void;
use std::io;
use windows_sys::Win32::Storage::FileSystem::WriteFile;
use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualLock,
    VirtualUnlock,
};
use windows_sys::Win32::System::SystemInformation::{GetNativeSystemInfo, SYSTEM_INFO};

/// DE: Seitengröße, die jede Zuweisung höchstens als Ausrichtung verlangen darf. EN: Largest alignment a request may have.
pub(super) const MIN_PAGE: usize = 4096;

/// DE: Tatsächliche Seitengröße des Systems. EN: Actual system page size.
pub(super) fn page_size() -> Result<usize, SecretHeapError> {
    // SAFETY: Zero is a valid initial SYSTEM_INFO representation.
    let mut system: SYSTEM_INFO = unsafe { core::mem::zeroed() };
    // SAFETY: The output pointer is valid.
    unsafe { GetNativeSystemInfo(&raw mut system) };
    let page = system.dwPageSize as usize;
    if page < MIN_PAGE || !page.is_power_of_two() {
        return Err(SecretHeapError::Map(io::Error::other("invalid page size")));
    }
    Ok(page)
}

/// DE: Der gesperrte Bereich; wird beim Freigeben entsperrt und freigegeben. EN: The locked region; unlocked and released on drop.
pub(super) struct Arena {
    base: *mut u8,
    len: usize,
    // DE: Wird nach `Drop::drop` (Entsperren) freigegeben (#456). EN: Released after `Drop::drop` (unlock) (#456).
    _quota: Quota,
}

impl Arena {
    /// DE: `len` ist ein Vielfaches der Seitengröße. EN: `len` is a multiple of the page size.
    pub(super) fn new(len: usize) -> Result<Self, SecretHeapError> {
        let quota = reserve(len).map_err(SecretHeapError::Lock)?;
        // SAFETY: Neue, private Abbildung ohne feste Adresse; das Ergebnis wird auf null geprüft.
        let base = unsafe {
            VirtualAlloc(
                core::ptr::null(),
                len,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if base.is_null() {
            return Err(SecretHeapError::Map(io::Error::last_os_error()));
        }
        // SAFETY: `base..base + len` ist die eben angelegte Abbildung.
        if unsafe { VirtualLock(base, len) } == 0 {
            let err = io::Error::last_os_error();
            release(base, len, false);
            return Err(SecretHeapError::Lock(err));
        }
        Ok(Self {
            base: base.cast(),
            len,
            _quota: quota,
        })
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
        release(self.base.cast(), self.len, true);
    }
}

fn release(base: *mut c_void, len: usize, locked: bool) {
    // SAFETY: The caller owns this allocation and no private operation is using it.
    let unlocked = !locked || unsafe { VirtualUnlock(base, len) != 0 };
    // SAFETY: The caller owns this allocation; MEM_RELEASE requires zero size.
    let freed = unsafe { VirtualFree(base, 0, MEM_RELEASE) != 0 };
    if !unlocked || !freed {
        std::process::abort();
    }
}

/// DE: Schreibt ohne Sperre und ohne Zuweisung auf `stderr` (Fehler werden ignoriert). EN: Writes to `stderr` without lock
/// or allocation (errors are ignored).
pub(super) fn report(message: &[u8]) {
    let mut written = 0u32;
    let len = u32::try_from(message.len()).unwrap_or(0);
    // SAFETY: `message` ist ein gültiger Puffer, `written` eine gültige lokale Variable; ein Fehler ist unkritisch.
    unsafe {
        WriteFile(
            GetStdHandle(STD_ERROR_HANDLE),
            message.as_ptr(),
            len,
            &raw mut written,
            core::ptr::null_mut(),
        );
    }
}

#[cfg(test)]
#[path = "secret_heap_windows_tests.rs"]
mod tests;
