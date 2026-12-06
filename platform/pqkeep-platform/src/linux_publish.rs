//! DE: Veröffentlichung relativ zum geöffneten Zielordner.
//! EN: Publish relative to the open destination directory.

use rustix::fs::{AtFlags, CWD, Mode, OFlags, linkat, openat};
use rustix::io::Errno;
use std::{ffi::OsStr, fs::File, io, os::fd::AsRawFd, os::unix::fs::MetadataExt, path::Path};

/// DE: Namenlose Datei im Zielordner; nur fehlende Unterstützung ergibt None.
/// EN: Open an unnamed file in the destination directory; only unsupported operations return None.
///
/// # Errors
/// DE/EN: Berechtigungs- oder E/A-Fehler / permission or I/O errors.
pub fn unnamed_output(parent: &File) -> io::Result<Option<File>> {
    let flags = OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC;
    match openat(parent, ".", flags, Mode::RUSR | Mode::WUSR) {
        Ok(fd) => Ok(Some(fd.into())),
        Err(Errno::OPNOTSUPP | Errno::NOSYS) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// DE: Nur den offenen Inode unter genau einem Namen im offenen Zielordner verlinken.
/// EN: Link only the open inode under a single name in the held destination directory.
///
/// # Errors
/// DE/EN: Kollision, ungültiger Name, nicht unterstützt oder E/A-Fehler / collision, invalid name, unsupported or I/O error.
pub fn link_output(file: &File, parent: &File, name: &OsStr) -> io::Result<()> {
    if Path::new(name).file_name() != Some(name) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    match linkat(file, "", parent, name, AtFlags::EMPTY_PATH) {
        Ok(()) => return Ok(()),
        Err(Errno::NOENT | Errno::OPNOTSUPP | Errno::NOSYS) => {}
        Err(e) => return Err(e.into()),
    }
    let source = format!("/proc/self/fd/{}", file.as_raw_fd());
    let meta = match std::fs::metadata(&source) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(io::ErrorKind::Unsupported.into());
        }
        Err(e) => return Err(e),
    };
    let held = file.metadata()?;
    if held.dev() != meta.dev() || held.ino() != meta.ino() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    linkat(CWD, source.as_str(), parent, name, AtFlags::SYMLINK_FOLLOW).map_err(Into::into)
}
