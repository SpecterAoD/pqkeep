//! DE: Quellen race-sicher lesen (#338 PR 4): Beim Durchlauf wird die Identität jedes Ordners und
//! jeder Datei festgehalten (Gerät/Inode bzw. Datenträger/Datei-Index). Ordner werden ohne
//! Symlink-/Reparse-Folgen geöffnet, mit der erwarteten Identität verglichen und über ihr Handle
//! aufgelistet (Linux `/proc/self/fd/N`; Windows: Handle ohne „Löschen teilen“ während des
//! Auflistens). Dateien werden ebenso geöffnet und müssen reguläre Dateien mit derselben Identität
//! und Größe wie beim Durchlauf sein – sonst Abbruch ohne Ausgabe (`source_changed`).
//! EN: Reading sources race-safely (#338 PR 4): the walk records the identity of every directory
//! and file (device/inode or volume/file index). Directories are opened without following
//! symlinks/reparse points, compared with the expected identity and listed via their handle (Linux
//! `/proc/self/fd/N`; Windows: handle without delete sharing while listing). Files are opened the
//! same way and must be regular files with the identity and size seen during the walk – otherwise
//! abort without output (`source_changed`).

use std::fs::{self, File};
use std::path::Path;

use crate::fs_identity::Identity;
use crate::{Error, Result};

/// DE: Fehler „Quelle hat sich geändert“. EN: Error "source changed".
pub(crate) fn changed() -> Error {
    Error::InvalidInput {
        field: "source_changed",
    }
}

/// DE: Öffnen ohne Folgen; ein Symlink am Ende wird zu `source_changed`.
/// EN: Open without following; a symlink at the end becomes `source_changed`.
#[cfg(any(target_os = "linux", windows))]
fn open_directory(path: &Path) -> Result<File> {
    #[cfg(target_os = "linux")]
    let file = pqkeep_platform::open_directory(path).map_err(|e| {
        if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
            changed()
        } else {
            e.into()
        }
    })?;
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(crate::fs_identity::windows::NO_FOLLOW)
            .share_mode(crate::fs_identity::windows::SHARE_NO_DELETE)
            .open(path)?
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // DE/EN: FILE_ATTRIBUTE_REPARSE_POINT
        if file.metadata()?.file_attributes() & 0x400 != 0 {
            return Err(changed());
        }
    }
    Ok(file)
}

#[cfg(not(any(target_os = "linux", windows)))]
fn open_directory(_: &Path) -> Result<File> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported).into())
}

/// DE: Typ, Größe und Identität zusammen erfassen. EN: Observe type, length and identity together.
pub(crate) fn observe(path: &Path) -> Result<(fs::Metadata, Identity)> {
    #[cfg(windows)]
    {
        let file = crate::fs_identity::windows::open_attributes(path)?;
        Ok((file.metadata()?, Identity::of(&file)?))
    }
    #[cfg(not(windows))]
    {
        let meta = fs::symlink_metadata(path)?;
        let id = crate::fs_identity::from(&meta);
        Ok((meta, id))
    }
}

pub(crate) fn is_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

/// DE: Ordner `dir` mit erwarteter Identität `expected` auflisten (nur über sein Handle). Das
/// Handle wird zurückgegeben: Unter Windows hält der Aufrufer es bis zum Ende des Durchlaufs, damit
/// kein besuchter Ordner umbenannt oder ersetzt werden kann.
/// EN: List directory `dir` with expected identity `expected` (only via its handle). The handle is
/// returned: on Windows the caller keeps it until the walk ends so no visited directory can be
/// renamed or replaced.
pub(crate) fn list_dir(
    dir: &Path,
    expected: Identity,
) -> Result<(Vec<fs::DirEntry>, File, Vec<File>)> {
    #[cfg(windows)]
    let parents = pqkeep_platform::hold_ancestors(dir)?;
    #[cfg(not(windows))]
    let parents = Vec::new();
    let handle = open_directory(dir)?;
    if !handle.metadata()?.is_dir() || Identity::of(&handle)? != expected {
        return Err(changed());
    }
    #[cfg(target_os = "linux")]
    let source = crate::fs_identity::handle_path(&handle).ok_or_else(changed)?;
    #[cfg(not(target_os = "linux"))]
    let source = dir.to_path_buf();
    let entries = fs::read_dir(&source)?.collect::<std::io::Result<Vec<_>>>()?;
    Ok((entries, handle, parents))
}

/// DE: Quelldatei öffnen: reguläre Datei, gleiche Identität und Größe wie beim Durchlauf.
/// EN: Open a source file: regular file, same identity and size as during the walk.
pub(crate) fn open_file(path: &Path, expected: Identity, size: u64) -> Result<File> {
    let file = pqkeep_platform::open_regular_nofollow(path).map_err(|e| {
        #[cfg(target_os = "linux")]
        if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
            return changed();
        }
        if e.kind() == std::io::ErrorKind::InvalidData {
            changed()
        } else {
            e.into()
        }
    })?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() != size || Identity::of(&file)? != expected {
        return Err(changed());
    }
    Ok(file)
}
