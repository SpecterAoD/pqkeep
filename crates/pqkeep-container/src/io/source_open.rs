//! Reading sources race-safely (#338): the source is observed once (kind, identity, size), then opened
//! without following symlinks. It must be a regular file with the identity and size observed before –
//! otherwise abort without output (`source_changed`).

use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use crate::fs_identity::Identity;
use crate::{Error, Result};

/// DE: Fehler „Quelle hat sich geändert“. EN: Error "source changed".
pub(crate) fn changed() -> Error {
    Error::InvalidInput {
        field: "source_changed",
    }
}

/// Open without following; a symlink at the end becomes `source_changed`. With `O_NONBLOCK` a FIFO
/// swapped in never blocks on open and is then rejected as "not a regular file" (#365).
fn open_nofollow(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => changed(),
            _ => Error::from(e),
        })
}

/// Kind of an observed file system object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    File,
    Other,
}

/// Kind, identity and length from **one** `lstat` without following (#338 part 3).
pub(crate) fn observe(path: &Path) -> Result<(Kind, Identity, u64)> {
    let meta = fs::symlink_metadata(path)?;
    let kind = if meta.is_file() {
        Kind::File
    } else {
        Kind::Other
    };
    Ok((kind, crate::fs_identity::from(&meta), meta.len()))
}

/// Opens a source file: regular file, same identity and size as observed before.
pub(crate) fn open_file(path: &Path, expected: Identity, size: u64) -> Result<File> {
    let file = open_nofollow(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() != size || Identity::of(&file)? != expected {
        return Err(changed());
    }
    Ok(file)
}

/// Size and timestamps of an open source before reading. Otherwise a change of equal length while
/// reading would yield a valid file with mixed content (#397). Limits: changes within one timestamp
/// tick and via `mmap` before write-back stay unnoticed; `ctime` also reacts to permission and link
/// changes (then abort, never silent continuation).
#[derive(PartialEq, Eq)]
pub struct Stamp([i64; 4], u64);

impl Stamp {
    pub(crate) fn of(file: &File) -> Result<Self> {
        let meta = file.metadata()?;
        let times = [
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
        ];
        Ok(Self(times, meta.len()))
    }

    /// DE: Nach dem Lesen aufrufen. EN: Call after reading.
    ///
    /// # Errors
    /// `source_changed` if the file changed since it was opened.
    pub fn ensure_unchanged(&self, file: &File) -> Result<()> {
        if Self::of(file)? == *self {
            Ok(())
        } else {
            Err(changed())
        }
    }
}

/// Opens a key file for reading: links are allowed, but only regular files. With `O_NONBLOCK`
/// opening a named pipe does not wait for a writer (#397).
pub(crate) fn open_regular(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(Error::InvalidInput { field: "source" });
    }
    Ok(file)
}

/// Opens a source race-safely: a regular file, never a link; returns it with its size.
///
/// # Errors
/// `source_changed` for anything else or a swapped source, otherwise [`Error::Io`].
pub fn regular_file(path: &Path) -> Result<(File, u64)> {
    let (kind, identity, size) = observe(path)?;
    if kind != Kind::File {
        return Err(changed());
    }
    let file = open_file(path, identity, size)?;
    // DE/EN: Race-Tests tauschen die Quelle nach dem Öffnen / race tests swap the source after opening.
    #[cfg(any(test, feature = "test-support"))]
    crate::test_support::faults::checkpoint(
        path,
        crate::test_support::faults::Point::AfterSourceObserve,
    )?;
    Ok((file, size))
}

/// Source of an encryption or signature: open handle and its state before reading. Callers check the
/// stamp before publishing; a change of equal length would otherwise yield a valid file with mixed
/// content (#397).
///
/// # Errors
/// As [`regular_file`].
pub fn stamped_file(path: &Path) -> Result<(File, Stamp)> {
    let (file, _) = regular_file(path)?;
    let stamp = Stamp::of(&file)?;
    #[cfg(any(test, feature = "test-support"))]
    crate::test_support::faults::checkpoint(
        path,
        crate::test_support::faults::Point::AfterSourceOpen,
    )?;
    Ok((file, stamp))
}
