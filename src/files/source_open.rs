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

use std::fs::{self, File, OpenOptions};
use std::path::Path;

use crate::fs_identity::Identity;
use crate::{Error, Result};

/// DE: Fehler „Quelle hat sich geändert“. EN: Error "source changed".
pub(crate) fn changed() -> Error {
    Error::InvalidInput {
        field: "source_changed",
    }
}

/// DE: Linux: Ordner mit `O_DIRECTORY`, Dateien mit `O_NONBLOCK` – ein dazwischen gesetztes FIFO
/// blockiert nie beim Öffnen und wird danach als „keine reguläre Datei“ abgewiesen (Codex-Fund #365).
/// EN: Linux: directories with `O_DIRECTORY`, files with `O_NONBLOCK` – a FIFO swapped in never
/// blocks on open and is then rejected as "not a regular file" (Codex finding #365).
fn options(dir: bool) -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let kind = if dir {
            libc::O_DIRECTORY
        } else {
            libc::O_NONBLOCK
        };
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | kind);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = dir;
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // DE/EN: FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS
        options.custom_flags(crate::fs_identity::windows::NO_FOLLOW);
    }
    options
}

/// DE: Öffnen ohne Folgen; ein Symlink am Ende wird zu `source_changed`.
/// EN: Open without following; a symlink at the end becomes `source_changed`.
fn open_nofollow(path: &Path, dir: bool) -> Result<File> {
    let file = options(dir).open(path).map_err(|e| {
        // DE/EN: ELOOP = Symlink, ENOTDIR = kein Ordner / symlink, not a directory
        #[cfg(target_os = "linux")]
        if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
            return changed();
        }
        Error::from(e)
    })?;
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

/// DE: Art eines beobachteten Eintrags. EN: Kind of an observed entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Dir,
    File,
    Link,
    Other,
}

/// DE: Art, Identität und Länge aus **einer** Messung ohne Folgen (#338 Teil 3): Unix ein
/// `lstat`, Windows ein Handle ohne Reparse-Folgen. EN: Kind, identity and length from **one**
/// observation without following (#338 part 3): one `lstat` on Unix, one handle without
/// following reparse points on Windows.
pub(crate) fn observe(path: &Path) -> Result<(Kind, Identity, u64)> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        let handle = crate::fs_identity::windows::open_attributes(path)?;
        let meta = handle.metadata()?;
        // DE/EN: FILE_ATTRIBUTE_REPARSE_POINT
        let kind = if meta.file_attributes() & 0x400 != 0 {
            Kind::Link
        } else {
            kind_of(meta.file_type())
        };
        Ok((kind, Identity::of(&handle)?, meta.len()))
    }
    #[cfg(not(windows))]
    {
        let meta = fs::symlink_metadata(path)?;
        Ok((
            kind_of(meta.file_type()),
            crate::fs_identity::from(&meta),
            meta.len(),
        ))
    }
}

fn kind_of(file_type: fs::FileType) -> Kind {
    if file_type.is_symlink() {
        Kind::Link
    } else if file_type.is_dir() {
        Kind::Dir
    } else if file_type.is_file() {
        Kind::File
    } else {
        Kind::Other
    }
}

/// DE: Ordner `dir` mit erwarteter Identität `expected` auflisten (nur über sein Handle). Das
/// Handle wird zurückgegeben: Unter Windows hält der Aufrufer es bis zum Ende des Durchlaufs, damit
/// kein besuchter Ordner umbenannt oder ersetzt werden kann.
/// EN: List directory `dir` with expected identity `expected` (only via its handle). The handle is
/// returned: on Windows the caller keeps it until the walk ends so no visited directory can be
/// renamed or replaced.
pub(crate) fn list_dir(dir: &Path, expected: Identity) -> Result<(Vec<fs::DirEntry>, File)> {
    #[cfg(windows)]
    let handle = {
        use std::os::windows::fs::OpenOptionsExt;
        let mut options = options(true);
        options.share_mode(crate::fs_identity::windows::SHARE_NO_DELETE);
        options.open(dir)?
    };
    #[cfg(not(windows))]
    let handle = open_nofollow(dir, true)?;
    if !handle.metadata()?.is_dir() || Identity::of(&handle)? != expected {
        return Err(changed());
    }
    #[cfg(target_os = "linux")]
    let source = crate::fs_identity::handle_path(&handle).ok_or_else(changed)?;
    #[cfg(not(target_os = "linux"))]
    let source = dir.to_path_buf();
    let entries = fs::read_dir(&source)?.collect::<std::io::Result<Vec<_>>>()?;
    Ok((entries, handle))
}

/// DE: Art, Identität und Größe eines aufgelisteten Eintrags aus einer Messung: Unix relativ zum
/// geprüften Ordner-Handle (`fstatat` ohne Folgen), Windows über den Pfad, während alle besuchten
/// Ordner gesperrt sind. EN: Kind, identity and size of a listed entry from one observation: Unix
/// relative to the checked directory handle (`fstatat` without following), Windows via the path
/// while all visited directories are locked.
pub(crate) fn observe_entry(child: &fs::DirEntry, abs: &Path) -> Result<(Kind, Identity, u64)> {
    #[cfg(unix)]
    {
        let _ = abs;
        let meta = child.metadata()?;
        Ok((
            kind_of(meta.file_type()),
            crate::fs_identity::from(&meta),
            meta.len(),
        ))
    }
    #[cfg(not(unix))]
    {
        let _ = child;
        observe(abs)
    }
}

/// DE: Quelldatei öffnen: reguläre Datei, gleiche Identität und Größe wie beim Durchlauf.
/// EN: Open a source file: regular file, same identity and size as during the walk.
pub(crate) fn open_file(path: &Path, expected: Identity, size: u64) -> Result<File> {
    let file = open_nofollow(path, false)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() != size || Identity::of(&file)? != expected {
        return Err(changed());
    }
    Ok(file)
}
