//! DE: fstatat ohne Linkverfolgung in ein exklusives stabiles Ziel.
//! EN: fstatat without symlink following into exclusive stable storage.
use super::{IdentityCapture, SourceMetadata, Zeroize, io};
use std::ffi::CStr;

impl SourceMetadata {
    /// DE: Metadaten ohne Linkverfolgung direkt erfassen; Caller schützt seinen Record.
    /// EN: Capture metadata without following links; caller protects the record.
    /// # Errors
    /// DE/EN: Native Verweigerung oder negative Länge / native refusal or negative size.
    pub fn capture(&mut self, path: &CStr) -> io::Result<()> {
        self.capture_flags(path, libc::AT_SYMLINK_NOFOLLOW)
    }

    /// DE: Zielmetadaten wie `std::metadata` erfassen; Caller sperrt den Record vorab.
    /// EN: Capture target metadata like `std::metadata`; caller prelocks the record.
    /// # Errors
    /// DE/EN: Native Verweigerung oder negative Laenge / native refusal or negative length.
    pub fn capture_follow(&mut self, path: &CStr) -> io::Result<()> {
        self.capture_flags(path, 0)
    }

    fn capture_flags(&mut self, path: &CStr, flags: i32) -> io::Result<()> {
        self.zeroize();
        // DE: SDK-Typ statt Layoutnachbau; lebender NUL-Pfad und exklusives Ziel.
        // SAFETY: CStr is terminated and live through this synchronous call. The
        // actual libc::stat destination is aligned, exclusive and writable in full.
        let result = unsafe {
            libc::fstatat(
                libc::AT_FDCWD,
                path.as_ptr(),
                self.native.as_mut_ptr(),
                flags,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        self.decode()
    }

    /// DE: Offenen eigenen Handle direkt in den vorab gesperrten Record abfragen.
    /// EN: Query an owned open handle directly into the prelocked record.
    /// # Errors
    /// DE/EN: Nativer Abfragefehler / native query failure.
    pub fn capture_file(&mut self, file: &std::fs::File) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        self.zeroize();
        // DE: File haelt den FD lebend; exklusives korrekt ausgerichtetes libc-Ziel.
        // SAFETY: File retains the descriptor through this synchronous call. The
        // actual libc::stat destination is aligned, exclusive and writable in full.
        if unsafe { libc::fstat(file.as_raw_fd(), self.native.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        self.decode()
    }

    fn decode(&mut self) -> io::Result<()> {
        // DE: Nur nach erfolgreicher vollständiger Initialisierung ausleihen.
        // SAFETY: Successful fstat/fstatat initialized this actual stat object; no
        // whole private record is copied, and this borrow cannot outlive self.
        let native = unsafe { self.native.assume_init_ref() };
        self.bytes = u64::try_from(native.st_size).map_err(|_| io::ErrorKind::InvalidData)?;
        self.file = native.st_mode & libc::S_IFMT == libc::S_IFREG;
        self.directory = native.st_mode & libc::S_IFMT == libc::S_IFDIR;
        self.symlink = native.st_mode & libc::S_IFMT == libc::S_IFLNK;
        self.device = native.st_dev;
        self.index = native.st_ino;
        self.identity = IdentityCapture::Captured;
        self.owner = native.st_uid;
        self.mode = native.st_mode;
        Ok(())
    }
}
