//! DE: Identität der eigenen Ausgabe (#338): Nach dem Anlegen einer Temporärausgabe darf ein
//! Angreifer mit Schreibrecht im Zielordner ihren **Namen** austauschen. Deshalb merkt sich PQKeep
//! Gerät und Inode des offenen Objekts, veröffentlicht Dateien unter Linux über den offenen
//! Deskriptor (`/proc/self/fd/N`) statt über den Namen und prüft nach jedem Veröffentlichen, dass
//! unter dem Zielnamen wirklich das eigene Objekt liegt – sonst Fehler statt Erfolg.
//! Windows: Identität = Datenträger-Seriennummer + Datei-Index; Veröffentlichen per Umbenennen über
//! das Handle; die Temporärausgabe ist ohne „Löschen teilen“ geöffnet und daher von anderen nicht
//! umbenennbar.
//! EN: Identity of our own output (#338): after a temporary output is created, an attacker with
//! write access to the target directory may swap its **name**. PQKeep therefore remembers device
//! and inode of the open object, publishes files on Linux via the open descriptor
//! (`/proc/self/fd/N`) instead of the name and checks after every publication that the target name
//! really holds our object – otherwise an error instead of success. Windows: identity = volume
//! serial + file index; publication by renaming via the handle; the temporary output is opened
//! without delete sharing and thus cannot be renamed by others.

use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;

/// DE: Gerät und Inode (Unix) bzw. Datenträger und Datei-Index (Windows).
/// EN: Device and inode (Unix) or volume and file index (Windows).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(windows)]
    volume: u32,
    #[cfg(windows)]
    index: u64,
}

impl Identity {
    /// DE: Identität eines offenen Objekts. EN: Identity of an open object.
    pub(crate) fn of(file: &File) -> io::Result<Self> {
        #[cfg(windows)]
        {
            let (volume, index) = pqkeep_platform::file_id(file)?;
            Ok(Self { volume, index })
        }
        #[cfg(not(windows))]
        Ok(from(&file.metadata()?))
    }

    /// DE: Identität unter einem Namen, ohne Symlinks/Reparse-Punkten zu folgen.
    /// EN: Identity under a name without following symlinks/reparse points.
    pub(crate) fn at(path: &Path) -> io::Result<Self> {
        #[cfg(windows)]
        return Self::of(&windows::open_attributes(path)?);
        #[cfg(not(windows))]
        Ok(from(&fs::symlink_metadata(path)?))
    }
}

/// DE: Windows-Konstanten und Öffnen ohne Reparse-Folgen. EN: Windows constants, open without follow.
#[cfg(windows)]
pub(crate) mod windows {
    use std::fs::{File, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;

    /// DE/EN: `FILE_READ_ATTRIBUTES`.
    pub const READ_ATTRIBUTES: u32 = 0x0000_0080;
    /// DE/EN: `DELETE`.
    pub const DELETE: u32 = 0x0001_0000;
    /// DE/EN: `READ_CONTROL` (Sicherheitsbeschreibung lesen / read the security descriptor).
    pub const READ_CONTROL: u32 = 0x0002_0000;
    /// DE/EN: `GENERIC_WRITE`.
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
    /// DE: Lesen und Schreiben teilen, Löschen/Umbenennen nicht. EN: Share read/write, not delete.
    pub const SHARE_NO_DELETE: u32 = 0x1 | 0x2;
    /// DE/EN: `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`.
    pub const NO_FOLLOW: u32 = 0x0020_0000 | 0x0200_0000;

    /// DE: Nur Attribute lesen, Reparse-Punkten nicht folgen. EN: Read attributes only, no follow.
    pub fn open_attributes(path: &Path) -> std::io::Result<File> {
        OpenOptions::new()
            .access_mode(READ_ATTRIBUTES)
            .share_mode(0x1 | 0x2 | 0x4)
            .custom_flags(NO_FOLLOW)
            .open(path)
    }
}

/// DE: Identität aus Metadaten (Unix, ohne Folgen ermittelt). EN: Identity from metadata (Unix).
#[cfg(unix)]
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

/// DE: Pfad, über den das offene Objekt unabhängig von seinem Namen erreichbar ist (Linux:
/// `/proc/self/fd/N`, nur wenn er wirklich auf dieses Objekt zeigt). EN: Path reaching the open
/// object independent of its name (Linux: `/proc/self/fd/N`, only if it really points to it).
#[cfg(target_os = "linux")]
pub(crate) fn handle_path(file: &File) -> Option<PathBuf> {
    use std::os::fd::AsRawFd;
    let path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
    let id = Identity::of(file).ok()?;
    fs::metadata(&path)
        .is_ok_and(|meta| from(&meta) == id)
        .then_some(path)
}

/// DE: Eigenen Temporärnamen freigeben (Windows über das Handle, da ohne „Löschen teilen“ offen).
/// EN: Release our own temporary name (Windows via the handle, as it is open without delete sharing).
pub(crate) fn release_name(temp: &Path, handle: &File) -> io::Result<()> {
    #[cfg(windows)]
    {
        let _ = temp;
        pqkeep_platform::delete_on_close(handle)
    }
    #[cfg(not(windows))]
    {
        let _ = handle;
        fs::remove_file(temp)
    }
}

/// DE: Offenes Objekt `handle` (Name `from`) nach `to` umbenennen; `replace` ersetzt ein Ziel.
/// Windows per Handle, sonst über den Namen. EN: Rename the open object `handle` (name `from`)
/// to `to`; `replace` replaces a target. Windows via the handle, else via the name.
pub(crate) fn rename_handle(
    handle: &File,
    from: &Path,
    to: &Path,
    replace: bool,
) -> io::Result<()> {
    #[cfg(windows)]
    {
        let _ = from;
        if replace {
            pqkeep_platform::publish_pending(handle, to, true)
        } else {
            pqkeep_platform::rename_no_replace(handle, to)
        }
    }
    #[cfg(not(windows))]
    {
        let _ = handle;
        if replace {
            fs::rename(from, to)
        } else {
            rename_noreplace(from, to)
        }
    }
}

/// DE: Atomar ohne Ersetzen umbenennen. EN: Rename atomically without replacement.
pub(crate) fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE).map_err(Into::into)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        let handle = fs::OpenOptions::new()
            .access_mode(windows::DELETE | windows::READ_ATTRIBUTES)
            .share_mode(windows::SHARE_NO_DELETE)
            .custom_flags(windows::NO_FOLLOW)
            .open(from)?;
        if handle.metadata()?.file_attributes() & 0x400 != 0 {
            return Err(replaced());
        }
        pqkeep_platform::rename_no_replace(&handle, to)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (from, to);
        Err(ErrorKind::Unsupported.into())
    }
}

/// DE: Leert einen Ordner über einen Pfad (z. B. den Handle-Pfad), ohne Symlinks zu folgen.
/// EN: Empties a directory via a path (e.g. the handle path) without following symlinks.
pub(crate) fn clear_dir(path: &Path) {
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        let child = entry.path();
        let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
        let _ = if is_dir {
            fs::remove_dir_all(&child)
        } else {
            fs::remove_file(&child)
        };
    }
}
