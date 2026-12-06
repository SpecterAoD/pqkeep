//! DE: Reguläre Eingaben ohne Folgen von Verknüpfungen öffnen.
//! EN: Open regular inputs without following links.

use std::{fs::File, io, path::Path};

/// DE: Identität, Größe und Typ vor dem ersten Lesen verifizieren.
/// EN: Verify identity, length and type before the first read.
///
/// # Errors
/// DE/EN: Ungültiger Typ, geänderte Quelle oder Betriebssystemfehler / invalid type, changed source or OS error.
#[cfg(target_os = "linux")]
pub fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    let parent = crate::open_parent(path)?;
    open_regular_at(
        &parent,
        path.file_name().ok_or(io::ErrorKind::InvalidInput)?,
    )
}

/// DE: Eine einzelne reguläre Datei relativ zum gewählten Elternordner öffnen.
/// EN: Open a single regular file relative to its selected parent.
///
/// # Errors
/// DE/EN: Ungültiger Name, neuer Inode oder E/A-Fehler / invalid name, changed inode or I/O error.
#[cfg(target_os = "linux")]
pub fn open_regular_at(parent: &File, name: &std::ffi::OsStr) -> io::Result<File> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, openat, statat};
    use std::os::unix::fs::MetadataExt;
    if Path::new(name).file_name() != Some(name) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let selected = statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(selected.st_mode) != FileType::RegularFile {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW;
    let file = File::from(openat(parent, name, flags, Mode::empty())?);
    let meta = file.metadata()?;
    if !meta.is_file()
        || selected.st_dev != meta.dev()
        || selected.st_ino != meta.ino()
        || u64::try_from(selected.st_size).ok() != Some(meta.len())
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

/// DE: Windows-Eingabe ohne Reparse-Folgen und mit stabilen Vorgängern öffnen.
/// EN: Open Windows input without following reparse points and with stable ancestors.
///
/// # Errors
/// DE/EN: Ungültiger Typ, geänderte Quelle oder Betriebssystemfehler / invalid type, changed source or OS error.
#[cfg(windows)]
pub fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    let path = std::path::absolute(path)?;
    let _parents = crate::hold_ancestors(&path)?;
    let flags = 0x0020_0000 | 0x0200_0000;
    let selected = File::options()
        .access_mode(0x80)
        .share_mode(3)
        .custom_flags(flags)
        .open(&path)?;
    let meta = selected.metadata()?;
    if !meta.is_file() || meta.file_attributes() & 0x400 != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let file = File::options()
        .read(true)
        .share_mode(3)
        .custom_flags(flags)
        .open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file()
        || opened.file_attributes() & 0x400 != 0
        || opened.len() != meta.len()
        || crate::file_id(&selected)? != crate::file_id(&file)?
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

/// DE/EN: Ohne nachweisbaren Schutz ablehnen / refuse without a verified implementation.
///
/// # Errors
/// DE/EN: Immer / always `Unsupported`.
#[cfg(not(any(target_os = "linux", windows)))]
pub fn open_regular_nofollow(_: &Path) -> io::Result<File> {
    Err(io::ErrorKind::Unsupported.into())
}
