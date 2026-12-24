//! Identity of our own output (#338): after a temporary output is created, an attacker with write
//! access to the target directory may swap its **name**. PQKeep therefore remembers device and inode
//! of the open object, publishes files via the open descriptor (`/proc/self/fd/N`) instead of the
//! name and checks after every publication that the target name really holds our object – otherwise
//! an error instead of success.

use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

/// Device and inode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    dev: u64,
    ino: u64,
}

impl Identity {
    /// DE: Identität eines offenen Objekts. EN: Identity of an open object.
    pub(crate) fn of(file: &File) -> io::Result<Self> {
        Ok(from(&file.metadata()?))
    }

    /// Identity under a name without following symlinks.
    pub(crate) fn at(path: &Path) -> io::Result<Self> {
        Ok(from(&fs::symlink_metadata(path)?))
    }
}

/// Identity from metadata obtained without following.
pub(crate) fn from(meta: &fs::Metadata) -> Identity {
    use std::os::unix::fs::MetadataExt;
    Identity {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

/// DE: Fehler „Ausgabe wurde ausgetauscht“. EN: Error "output was replaced".
pub(crate) fn replaced() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "output replaced")
}

/// DE: Liegt unter `path` (ohne Symlink-Folgen) das Objekt `id`? EN: Does `path` hold object `id`?
pub(crate) fn is_own(path: &Path, id: Identity) -> bool {
    Identity::at(path).is_ok_and(|found| found == id)
}

/// DE: Nach dem Veröffentlichen: Ziel muss das eigene Objekt sein. EN: After publishing: own object.
pub(crate) fn verify(path: &Path, id: Identity) -> io::Result<()> {
    if is_own(path, id) {
        Ok(())
    } else {
        Err(replaced())
    }
}

/// Path reaching the open object independent of its name (`/proc/self/fd/N`, only if it really
/// points to it).
pub(crate) fn handle_path(file: &File) -> Option<PathBuf> {
    use std::os::fd::AsRawFd;
    #[cfg(any(test, feature = "test-support"))]
    if crate::test_support::switches::no_proc() {
        return None;
    }
    let path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
    let id = Identity::of(file).ok()?;
    fs::metadata(&path)
        .is_ok_and(|meta| from(&meta) == id)
        .then_some(path)
}

/// DE: Verlinkt das offene Objekt als `target` (scheitert, wenn `target` existiert). `Ok(false)`:
/// über den Deskriptor nicht möglich (kein `/proc`) – der Aufrufer nimmt den Namen und
/// prüft danach. Ursachen, an denen auch der Name nichts ändert (voll, Kontingent, E/A-Fehler, nur
/// lesbar, zu viele Links, Name zu lang), werden gemeldet statt verdeckt (#397).
/// EN: Links the open object as `target` (fails if it exists). `Ok(false)`: not possible via the
/// descriptor (no `/proc`) – the caller uses the name and verifies. Causes that the name
/// cannot change either (full, quota, I/O error, read-only, too many links, name too long) are
/// reported instead of hidden (#397).
///
/// # Errors
/// The error of the failed system call.
pub fn link_handle(file: &File, target: &Path) -> io::Result<bool> {
    use rustix::fs::{AtFlags, CWD, linkat};
    use rustix::io::Errno;
    let Some(source) = handle_path(file) else {
        return Ok(false);
    };
    match linkat(CWD, &source, CWD, target, AtFlags::SYMLINK_FOLLOW) {
        Ok(()) => Ok(true),
        Err(Errno::EXIST) => Err(ErrorKind::AlreadyExists.into()),
        Err(
            cause @ (Errno::NOSPC
            | Errno::DQUOT
            | Errno::IO
            | Errno::ROFS
            | Errno::MLINK
            | Errno::NAMETOOLONG),
        ) => Err(cause.into()),
        Err(_) => Ok(false),
    }
}

/// Releases our own temporary name.
pub(crate) fn release_name(temp: &Path) -> io::Result<()> {
    fs::remove_file(temp)
}

/// Renames without replacing (`renameat2(RENAME_NOREPLACE)`); where the file system cannot: check
/// and rename.
pub(crate) fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    #[cfg(any(test, feature = "test-support"))]
    let result = if crate::test_support::switches::no_rename_noreplace() {
        Err(rustix::io::Errno::INVAL)
    } else {
        renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE)
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let result = renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE);
    match result {
        Ok(()) => return Ok(()),
        Err(rustix::io::Errno::EXIST) => return Err(ErrorKind::AlreadyExists.into()),
        // Without RENAME_NOREPLACE (e.g. FAT) only "check, then rename" – replaceable, so only
        // where other accounts cannot create names, not even with the sticky bit (#338, #440).
        Err(rustix::io::Errno::INVAL | rustix::io::Errno::NOSYS) => {
            crate::fs_policy::ensure_no_foreign_names_io(to)?;
        }
        Err(e) => return Err(e.into()),
    }
    if fs::symlink_metadata(to).is_ok() {
        return Err(ErrorKind::AlreadyExists.into());
    }
    fs::rename(from, to)
}
