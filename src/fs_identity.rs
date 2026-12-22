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
}

impl Identity {
    /// DE: Identität eines offenen Objekts. EN: Identity of an open object.
    pub(crate) fn of(file: &File) -> io::Result<Self> {
        Ok(from(&file.metadata()?))
    }

    /// DE: Identität unter einem Namen, ohne Symlinks/Reparse-Punkten zu folgen.
    /// EN: Identity under a name without following symlinks/reparse points.
    pub(crate) fn at(path: &Path) -> io::Result<Self> {
        Ok(from(&fs::symlink_metadata(path)?))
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
    #[cfg(test)]
    if crate::fs_test_switches::no_proc() {
        return None;
    }
    let path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
    let id = Identity::of(file).ok()?;
    fs::metadata(&path)
        .is_ok_and(|meta| from(&meta) == id)
        .then_some(path)
}

/// DE: Verlinkt das offene Objekt als `target` (scheitert, wenn `target` existiert). `Ok(false)`:
/// über den Deskriptor nicht möglich (kein `/proc`, Sandbox) – der Aufrufer nimmt den Namen und
/// prüft danach. Ursachen, an denen auch der Name nichts ändert (voll, Kontingent, E/A-Fehler, nur
/// lesbar, zu viele Links, Name zu lang), werden gemeldet statt verdeckt (#397).
/// EN: Links the open object as `target` (fails if it exists). `Ok(false)`: not possible via the
/// descriptor (no `/proc`, sandbox) – the caller uses the name and verifies. Causes that the name
/// cannot change either (full, quota, I/O error, read-only, too many links, name too long) are
/// reported instead of hidden (#397).
#[cfg(target_os = "linux")]
pub(crate) fn link_handle(file: &File, target: &Path) -> io::Result<bool> {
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

/// DE: Andere Systeme: immer über den Namen. EN: Other systems: always via the name.
#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)] // DE/EN: gleiche Signatur wie unter Linux / same signature as on Linux
pub(crate) fn link_handle(_file: &File, _target: &Path) -> io::Result<bool> {
    Ok(false)
}

/// DE: Eigenen Temporärnamen freigeben (Windows über das Handle, da ohne „Löschen teilen“ offen).
/// EN: Release our own temporary name (Windows via the handle, as it is open without delete sharing).
pub(crate) fn release_name(temp: &Path, handle: &File) -> io::Result<()> {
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
    {
        let _ = handle;
        if replace {
            fs::rename(from, to)
        } else {
            rename_noreplace(from, to)
        }
    }
}

/// DE: Umbenennen ohne Ersetzen (Linux `renameat2(RENAME_NOREPLACE)`); wo das Dateisystem es nicht
/// kann: prüfen und umbenennen. EN: Rename without replacing (Linux `renameat2(RENAME_NOREPLACE)`);
/// where the file system cannot: check and rename.
pub(crate) fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{CWD, RenameFlags, renameat_with};
        #[cfg(test)]
        let result = if crate::fs_test_switches::no_rename_noreplace() {
            Err(rustix::io::Errno::INVAL)
        } else {
            renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE)
        };
        #[cfg(not(test))]
        let result = renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE);
        match result {
            Ok(()) => return Ok(()),
            Err(rustix::io::Errno::EXIST) => return Err(ErrorKind::AlreadyExists.into()),
            // DE: Ohne RENAME_NOREPLACE (z. B. FAT) nur „prüfen, dann umbenennen“ – das ist ersetzbar,
            //     daher nur, wo fremde Konten keine Namen anlegen können, auch nicht mit Sticky-Bit
            //     (#338 Teil 2, CodeRabbit #440).
            // EN: Without RENAME_NOREPLACE (e.g. FAT) only "check, then rename" – replaceable, so
            //     only where other accounts cannot create names, not even with the sticky bit
            //     (#338 part 2, CodeRabbit #440).
            Err(rustix::io::Errno::INVAL | rustix::io::Errno::NOSYS) => {
                crate::fs_policy::ensure_no_foreign_names_io(to)?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    if fs::symlink_metadata(to).is_ok() {
        return Err(ErrorKind::AlreadyExists.into());
    }
    fs::rename(from, to)
}

/// DE: Leert einen Ordner über einen Pfad (z. B. den Handle-Pfad), ohne Symlinks zu folgen.
/// Entfernt alles Löschbare und meldet danach den ersten Fehler (#397).
/// EN: Empties a directory via a path (e.g. the handle path) without following symlinks. Removes
/// everything removable and then reports the first error (#397).
pub(crate) fn clear_dir(path: &Path) -> io::Result<()> {
    let mut result = Ok(());
    for entry in fs::read_dir(path)? {
        result = result.and(entry.and_then(|entry| {
            if entry.file_type()?.is_dir() {
                fs::remove_dir_all(entry.path())
            } else {
                fs::remove_file(entry.path())
            }
        }));
    }
    result
}
