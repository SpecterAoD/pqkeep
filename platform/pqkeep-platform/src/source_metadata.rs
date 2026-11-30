//! DE: Native Metadaten direkt im vorab geschützten Caller-Record erfassen.
//! EN: Capture native metadata directly in the caller's preprotected record.
use std::io;
#[cfg(target_os = "linux")]
use std::mem::MaybeUninit;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(target_os = "linux")]
type Native = libc::stat;
#[cfg(windows)]
type Native = windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION;
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_TAG_INFO, WIN32_FIND_DATAW};

// DE: Leere oder durch erfolgreichen nativen Aufruf erfasste Identitaet.
// EN: Empty identity or one captured by a successful native call.
enum IdentityCapture {
    Empty,
    Captured,
}
impl Zeroize for IdentityCapture {
    fn zeroize(&mut self) {
        *self = Self::Empty;
    }
}

/// DE: Öffentlich leer erzeugen; vor capture stabil sperren. Keine Clone/Debug-Kopie.
/// EN: Construct public-empty; stably lock before capture. No Clone/Debug copy.
pub struct SourceMetadata {
    #[cfg(target_os = "linux")]
    native: MaybeUninit<Native>,
    #[cfg(windows)]
    native: Native,
    #[cfg(windows)]
    tag: FILE_ATTRIBUTE_TAG_INFO,
    #[cfg(windows)]
    find: WIN32_FIND_DATAW,
    file: bool,
    directory: bool,
    symlink: bool,
    bytes: u64,
    device: u64,
    index: u64,
    identity: IdentityCapture,
    #[cfg(target_os = "linux")]
    owner: u32,
    #[cfg(target_os = "linux")]
    mode: u32,
}

impl SourceMetadata {
    /// DE/EN: Nur öffentliche Anfangswerte / public initial values only.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            native: MaybeUninit::zeroed(),
            #[cfg(windows)]
            native: Native::default(),
            #[cfg(windows)]
            tag: FILE_ATTRIBUTE_TAG_INFO::default(),
            #[cfg(windows)]
            find: WIN32_FIND_DATAW::default(),
            file: false,
            directory: false,
            symlink: false,
            bytes: 0,
            device: 0,
            index: 0,
            identity: IdentityCapture::Empty,
            #[cfg(target_os = "linux")]
            owner: 0,
            #[cfg(target_os = "linux")]
            mode: 0,
        }
    }

    /// DE/EN: Reguläre Datei / regular file.
    #[must_use]
    pub const fn is_file(&self) -> bool {
        self.file
    }
    /// DE/EN: Verzeichnis / directory.
    #[must_use]
    pub const fn is_dir(&self) -> bool {
        self.directory
    }
    /// DE/EN: Symbolischer Verweis, ohne Verfolgung / symlink without following.
    #[must_use]
    pub const fn is_symlink(&self) -> bool {
        self.symlink
    }
    /// DE/EN: Dateigröße / file length.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// DE: Nur erfolgreich erfasste Identitaeten vergleichen; keine frei kopierbaren IDs.
    /// EN: Compare only successfully captured identities; expose no freely copyable IDs.
    #[must_use]
    pub fn same_identity(&self, other: &Self) -> bool {
        matches!(self.identity, IdentityCapture::Captured)
            && matches!(other.identity, IdentityCapture::Captured)
            && self.device == other.device
            && self.index == other.index
    }

    /// DE: Ausschliesslich die erfasste Identitaet in einen vorab geschuetzten Record kopieren.
    /// EN: Copy only captured identity into a preprotected record, not metadata or SDK storage.
    /// # Errors
    /// DE/EN: Identitaet nicht erfasst / identity was not captured.
    pub fn copy_identity_into(&self, output: &mut Self) -> io::Result<()> {
        output.zeroize();
        if !matches!(self.identity, IdentityCapture::Captured) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        output.device = self.device;
        output.index = self.index;
        output.identity = IdentityCapture::Captured;
        Ok(())
    }

    /// DE: Gepruefter privater Ordner des angegebenen Eigentuemers.
    /// EN: Verified private directory of the specified owner.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn is_private_directory(&self, owner: u32) -> bool {
        matches!(self.identity, IdentityCapture::Captured)
            && self.directory
            && self.owner == owner
            && self.mode.trailing_zeros() >= 6
    }

    /// DE/EN: Reparse-Attribut des erfassten Objekts / reparse attribute of captured object.
    #[cfg(windows)]
    #[must_use]
    pub fn has_reparse_point(&self) -> bool {
        self.native.dwFileAttributes & 0x400 != 0
    }
}

impl Zeroize for SourceMetadata {
    fn zeroize(&mut self) {
        #[cfg(target_os = "linux")]
        self.native.zeroize();
        #[cfg(windows)]
        self.wipe_windows();
        self.file.zeroize();
        self.directory.zeroize();
        self.symlink.zeroize();
        self.bytes.zeroize();
        self.device.zeroize();
        self.index.zeroize();
        self.identity.zeroize();
        #[cfg(target_os = "linux")]
        {
            self.owner.zeroize();
            self.mode.zeroize();
        }
    }
}
impl Drop for SourceMetadata {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for SourceMetadata {}

#[cfg(target_os = "linux")]
#[path = "source_metadata_linux.rs"]
mod linux;
#[cfg(windows)]
#[path = "source_metadata_windows.rs"]
mod windows;
#[cfg(windows)]
#[path = "source_metadata_windows_find.rs"]
mod windows_find;

#[cfg(windows)]
#[path = "source_metadata_windows_clear.rs"]
mod windows_clear;
