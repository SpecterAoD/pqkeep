//! DE: Direkte NT-Verzeichnisdaten in ausgerichtetem Caller-Puffer, keine Find-Records.
//! EN: Direct NT directory data in aligned caller storage, without Find records.
use std::{
    fs::File,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle},
    ptr,
};
use windows_sys::{
    Wdk::Storage::FileSystem::{FileNamesInformation, NtQueryDirectoryFile},
    Win32::{
        Foundation::{INVALID_HANDLE_VALUE, NTSTATUS, RtlNtStatusToDosError, STATUS_NO_MORE_FILES},
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_LIST_DIRECTORY, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            OPEN_EXISTING, SYNCHRONIZE,
        },
        System::IO::IO_STATUS_BLOCK,
    },
};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// DE: Caller muss diesen konkreten Owner und seine Ausgabepuffer vor Nutzung sperren.
/// EN: The caller must prelock this concrete owner and its output buffers before use.
/// DE/EN: Kein Clone/Debug, kein fremder/asynchroner Handle / no foreign or async handle.
pub struct DirectoryRead {
    file: Option<File>,
    status: IO_STATUS_BLOCK,
    metadata: crate::SourceMetadata,
    ended: bool,
    failed: bool,
}

impl DirectoryRead {
    /// DE/EN: Nur öffentlicher leerer Zustand / public empty state only.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            file: None,
            status: IO_STATUS_BLOCK::default(),
            metadata: crate::SourceMetadata::empty(),
            ended: false,
            failed: false,
        }
    }

    /// DE: Bereits nativen Pfad nur einmal öffnen; Root schützt Quelle und Owner.
    /// EN: Open an already native path once; root protects source and owner.
    /// # Errors
    /// DE/EN: Ungültiger Zustand/Pfad oder nativer Fehler / invalid state/path or native failure.
    pub fn open_into(&mut self, path: &[u16]) -> io::Result<()> {
        if self.file.is_some() || self.failed || self.ended {
            self.failed = true;
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if let Err(error) = crate::path_windows::validate(path) {
            self.failed = true;
            return Err(error);
        }
        // DE: Lebende NUL-Quelle, genau ein nicht vererbbarer synchroner Handle.
        // SAFETY: Validated NUL-terminated live path; null security/template means
        // no inheritance. NO OVERLAPPED, private owned handle: all later directory
        // queries are synchronous; no caller can substitute an async/foreign handle.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                FILE_LIST_DIRECTORY | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            self.failed = true;
            return Err(io::Error::last_os_error());
        }
        // DE: Erfolgreich erzeugtes Eigentum genau einmal übertragen.
        // SAFETY: Fresh successful CreateFileW handle transferred exactly once;
        // the private File is never exported, cloned, or used for overlapped I/O.
        self.file = Some(unsafe { File::from_raw_handle(handle) });
        let result = self.verify_opened();
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn verify_opened(&mut self) -> io::Result<()> {
        let file = self.file.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
        self.metadata.capture_file(file)?;
        if !self.metadata.is_dir() {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        Ok(())
    }

    /// DE: Vor erster Ausgabe die tatsaechliche offene Identitaet vergleichen.
    /// EN: Compare the actual open identity before the first output.
    #[must_use]
    pub fn matches_identity(&self, expected: &crate::SourceMetadata) -> bool {
        !self.failed && self.file.is_some() && self.metadata.same_identity(expected)
    }

    /// DE: Native `FileNamesInformation`-Bytes direkt in vollständig geliehenes Ziel.
    /// EN: Write native `FileNamesInformation` bytes directly into a complete borrowed target.
    /// # Errors
    /// DE/EN: Zustand/Puffer, native Fehler oder unvollständige Antwort / state/buffer/native/partial response.
    pub fn capture(&mut self, output: &mut [u32]) -> io::Result<Option<usize>> {
        if self.failed || self.file.is_none() {
            return self.reject(io::ErrorKind::InvalidInput.into());
        }
        if self.ended {
            return Ok(None);
        }
        let Ok(length) = u32::try_from(size_of_val(output)) else {
            return self.reject(io::ErrorKind::InvalidInput.into());
        };
        if length < 16 {
            return self.reject(io::ErrorKind::InvalidInput.into());
        }
        self.status.Anonymous.Pointer = ptr::null_mut();
        self.status.Information.zeroize();
        let file = self.file.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
        // DE: Exklusive ausgerichtete Ziele; synchroner Handle behält keine geborgten Zeiger.
        // SAFETY: Hidden known synchronous owned handle, no APC/event/async flag.
        // DWORD-aligned exclusive output covers exactly length valid bytes; u32
        // accepts every output bit pattern. Actual exclusive SDK status is complete.
        // Documented synchronous completion retains neither borrowed pointer.
        let status = unsafe {
            NtQueryDirectoryFile(
                file.as_raw_handle(),
                ptr::null_mut(),
                None,
                ptr::null(),
                &raw mut self.status,
                output.as_mut_ptr().cast(),
                length,
                FileNamesInformation,
                false,
                ptr::null(),
                false,
            )
        };
        self.completed(status, output.len())
    }

    fn completed(&mut self, status: NTSTATUS, words: usize) -> io::Result<Option<usize>> {
        if status == STATUS_NO_MORE_FILES {
            self.ended = true;
            return Ok(None);
        }
        if status != 0 {
            return self.reject(native_error(status));
        }
        let count = self.status.Information;
        if count < 12 || count > words * size_of::<u32>() {
            return self.reject(io::ErrorKind::InvalidData.into());
        }
        Ok(Some(count))
    }

    fn reject(&mut self, error: io::Error) -> io::Result<Option<usize>> {
        self.failed = true;
        Err(error)
    }
}

fn native_error(status: NTSTATUS) -> io::Error {
    // DE: Dokumentierte skalare Fehlerübersetzung ohne geborgte Datenzeiger.
    // SAFETY: Documented scalar NTSTATUS-to-Win32 error translation, no borrowed
    // input/output pointer, token/privilege or host-policy changes.
    let code = unsafe { RtlNtStatusToDosError(status) };
    i32::try_from(code).map_or_else(
        |_| io::ErrorKind::InvalidData.into(),
        io::Error::from_raw_os_error,
    )
}

impl Drop for DirectoryRead {
    fn drop(&mut self) {
        self.file = None;
        self.status.Anonymous.Pointer = ptr::null_mut();
        self.status.Information.zeroize();
        self.ended.zeroize();
        self.failed.zeroize();
        // DE/EN: Root löscht zusätzlich die gesamte Allokation samt Padding / full allocation and padding.
    }
}
impl ZeroizeOnDrop for DirectoryRead {}
