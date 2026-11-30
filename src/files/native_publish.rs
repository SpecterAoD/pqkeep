//! DE: Ausgabeoperationen ohne ungesperrte CString-/UTF16-Pfadkonversionen.
//! EN: Output operations without unlocked `CString`/UTF16 path conversions.

use super::native_path::NativePath;
#[cfg(target_os = "linux")]
use crate::Error;
use crate::Result;
#[cfg(target_os = "linux")]
use rustix::fs::{AtFlags, CWD, Mode, OFlags, RenameFlags};
use std::{fs::File, path::Path};

#[cfg(target_os = "linux")]
pub(crate) fn unnamed(directory: &Path) -> Result<Option<File>> {
    let path = NativePath::from_io_path(directory)?;
    // DE: Nur fehlende O_TMPFILE-Unterstuetzung/IO erlaubt den bestehenden benannten Pfad.
    // EN: Only O_TMPFILE support/IO failure allows the existing named path.
    Ok(rustix::fs::openat(
        CWD,
        path.c_str()?,
        OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .ok()
    .map(File::from))
}

#[cfg(target_os = "linux")]
pub(crate) fn link(from: &Path, to: &Path, follow: bool) -> Result<()> {
    let from = NativePath::from_io_path(from)?;
    let to = NativePath::from_io_path(to)?;
    let flags = if follow {
        AtFlags::SYMLINK_FOLLOW
    } else {
        AtFlags::empty()
    };
    rustix::fs::linkat(CWD, from.c_str()?, CWD, to.c_str()?, flags)
        .map_err(|error| std::io::Error::from(error).into())
}

#[cfg(target_os = "linux")]
pub(crate) fn rename(from: &Path, to: &Path, replace: bool) -> Result<()> {
    let from = NativePath::from_io_path(from)?;
    let to = NativePath::from_io_path(to)?;
    if replace {
        rustix::fs::renameat(CWD, from.c_str()?, CWD, to.c_str()?)
            .map_err(|error| std::io::Error::from(error).into())
    } else {
        // DE: Kein pruefen-und-umbenennen-Fallback: ein zwischenzeitliches Ziel bleibt erhalten.
        // EN: No check-then-rename fallback: a concurrently created target must survive.
        rustix::fs::renameat_with(CWD, from.c_str()?, CWD, to.c_str()?, RenameFlags::NOREPLACE)
            .map_err(|error| match error {
                rustix::io::Errno::INVAL | rustix::io::Errno::NOSYS => {
                    Error::Io(std::io::ErrorKind::Unsupported)
                }
                other => std::io::Error::from(other).into(),
            })
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn remove_file(path: &Path) -> Result<()> {
    let path = NativePath::from_io_path(path)?;
    rustix::fs::unlinkat(CWD, path.c_str()?, AtFlags::empty())
        .map_err(|error| std::io::Error::from(error).into())
}

#[cfg(target_os = "linux")]
pub(crate) fn sync_directory(directory: &Path) -> Result<()> {
    let path = NativePath::from_io_path(directory)?;
    // DE: Wie bisher IO best effort, aber eine Sperrverweigerung bleibt ein Fehler.
    // EN: IO remains best effort; lock refusal still propagates as an error.
    if let Ok(fd) = rustix::fs::openat(
        CWD,
        path.c_str()?,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        let _ = File::from(fd).sync_all();
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn rename_handle(file: &File, target: &Path, replace: bool) -> Result<()> {
    NativePath::from_io_path(target)?.rename_handle(file, replace)
}

#[cfg(windows)]
pub(crate) fn rename_directory(from: &Path, to: &Path) -> Result<()> {
    let source = NativePath::from_io_path(from)?;
    let file = source.open_directory_guard()?;
    rename_handle(&file, to, false)
}

#[cfg(all(test, target_os = "linux"))]
#[path = "native_publish_tests.rs"]
mod tests;
