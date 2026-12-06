//! DE: Pfadvorgänger ohne Symlink-Folgen durchlaufen. EN: Walk ancestors without following symlinks.

use rustix::fs::{CWD, Mode, OFlags, openat};
use std::{
    fs::File,
    io,
    path::{Component, Path},
};

/// DE: Den Elternordner komponentenweise am vorherigen Deskriptor öffnen.
/// EN: Open each directory component relative to its predecessor.
///
/// # Errors
/// DE/EN: Fehlender Name, Symlink oder Betriebssystemfehler / missing name, symlink or OS error.
pub fn open_parent(path: &Path) -> io::Result<File> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    open_directory(parent)
}

/// DE: Ordner über gehaltene Vorgänger ohne Symlinks öffnen.
/// EN: Open a directory through held ancestors without following symlinks.
///
/// # Errors
/// DE/EN: Kein Ordner, Symlink oder Betriebssystemfehler / not a directory, symlink or OS error.
pub fn open_directory(parent: &Path) -> io::Result<File> {
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut fd = openat(
        CWD,
        if parent.is_absolute() { "/" } else { "." },
        flags,
        Mode::empty(),
    )?;
    for component in parent.components() {
        match component {
            Component::Normal(_) | Component::ParentDir => {
                fd = openat(&fd, component.as_os_str(), flags, Mode::empty())?;
            }
            Component::CurDir | Component::RootDir => {}
            Component::Prefix(_) => return Err(io::ErrorKind::InvalidInput.into()),
        }
    }
    Ok(fd.into())
}
