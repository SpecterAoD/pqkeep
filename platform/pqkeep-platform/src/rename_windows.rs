//! DE: Umbenennungs-SDK-Record direkt im vorab gesperrten Caller-Ziel aufbauen.
//! EN: Build the rename SDK record directly in the caller's prelocked destination.

use std::{fs::File, io, os::windows::io::AsRawHandle};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_RENAME_INFO, FileRenameInfo, SetFileInformationByHandle,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

// DE: Maximaler Windows-Pfad samt Header/NUL; Geometrie vor jedem Zugriff pruefen.
// EN: Maximum Windows path including header/NUL; check geometry before every access.
/// DE/EN: Wortkapazitaet fuer maximalen Pfad plus SDK-Header / maximum path plus SDK header capacity.
pub const RENAME_STORAGE_WORDS: usize = 8196;

/// DE: Oeffentlich leer erzeugen, stabil sperren, dann rename aufrufen; keine Clone-Kopie.
/// EN: Construct public-empty, stably lock, then call rename; no Clone copy.
pub struct RenameInfo {
    used: u32,
}

impl RenameInfo {
    /// DE/EN: Nur oeffentliche Anfangswerte / public initial values only.
    #[must_use]
    pub const fn empty() -> Self {
        Self { used: 0 }
    }

    /// DE: Ziel geliehen, SDK-Puffer vor privater Befuellung vom Caller gesperrt.
    /// EN: Borrow the target; the caller prelocks both this record and the complete output.
    /// # Errors
    /// DE/EN: Ungueltige Geometrie oder nativer Rename-Fehler / invalid geometry or native rename failure.
    pub fn rename(
        &mut self,
        file: &File,
        target: &[u16],
        replace: bool,
        output: &mut [u64],
    ) -> io::Result<()> {
        self.zeroize();
        output.zeroize();
        self.fill(target, replace, output)?;
        // SAFETY: The owned live file handle has caller-provided DELETE access.
        // output is exclusively borrowed, aligned and initialized for used bytes;
        // fill checked the header/tail bounds. This synchronous API retains no pointer.
        let ok = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileRenameInfo,
                output.as_mut_ptr().cast(),
                self.used,
            )
        };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn fill(&mut self, target: &[u16], replace: bool, output: &mut [u64]) -> io::Result<()> {
        crate::path_windows::validate(target)?;
        if target.len() < 2 || target.len() > 32768 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let bytes = (target.len() - 1) * size_of::<u16>();
        let offset = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
        let size = (offset + bytes + size_of::<u16>()).max(size_of::<FILE_RENAME_INFO>());
        if size > size_of_val(output) || align_of::<FILE_RENAME_INFO>() > align_of::<u64>() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.used = u32::try_from(size).map_err(|_| io::ErrorKind::InvalidInput)?;
        let bytes = u32::try_from(bytes).map_err(|_| io::ErrorKind::InvalidInput)?;
        let info = output.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        // SAFETY: u64 storage has checked sufficient alignment and size for
        // the SDK header and complete UTF16 tail; no pointer is reconstructed.
        // All bytes were initialized, RootDirectory stays NULL, source and
        // exclusive destination are disjoint live borrows; no references escape.
        unsafe {
            (*info).Anonymous.ReplaceIfExists = replace;
            (*info).FileNameLength = bytes;
            let dest = (&raw mut (*info).FileName).cast::<u16>();
            std::ptr::copy_nonoverlapping(target.as_ptr(), dest, target.len());
        }
        Ok(())
    }
}

impl Zeroize for RenameInfo {
    fn zeroize(&mut self) {
        self.used.zeroize();
    }
}
impl Drop for RenameInfo {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for RenameInfo {}

#[cfg(test)]
#[path = "rename_windows_tests.rs"]
mod tests;
