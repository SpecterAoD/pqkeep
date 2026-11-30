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

#[path = "fs_identity_record.rs"]
mod record;
use crate::{Error, Result};
pub(crate) use record::Identity;

/// DE: Fehler „Ausgabe wurde ausgetauscht“. EN: Error "output was replaced".
pub(crate) fn replaced() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "output replaced")
}

/// DE: Liegt unter `path` (ohne Symlink-Folgen) das Objekt `id`? EN: Does `path` hold object `id`?
pub(crate) fn is_own(path: &Path, id: &Identity) -> Result<bool> {
    match Identity::at(path) {
        Ok(found) => Ok(found.matches(id)),
        Err(Error::Io(ErrorKind::NotFound)) => Ok(false),
        Err(error) => Err(error),
    }
}

/// DE: Nach dem Veröffentlichen: Ziel muss das eigene Objekt sein. EN: After publishing: own object.
pub(crate) fn verify(path: &Path, id: &Identity) -> Result<()> {
    if is_own(path, id)? {
        Ok(())
    } else {
        Err(replaced().into())
    }
}

#[cfg(target_os = "linux")]
#[path = "fs_identity_fd_path.rs"]
mod fd_path;
#[cfg(target_os = "linux")]
pub(crate) use fd_path::handle_path;

/// DE: Verlinkt das offene Objekt als `target` (scheitert, wenn `target` existiert). `Ok(false)`:
/// über den Deskriptor nicht möglich (kein `/proc`, Sandbox) – der Aufrufer nimmt den Namen und
/// prüft danach. EN: Links the open object as `target` (fails if it exists). `Ok(false)`: not
/// possible via the descriptor (no `/proc`, sandbox) – the caller uses the name and verifies.
#[cfg(target_os = "linux")]
pub(crate) fn link_handle(file: &File, target: &Path) -> Result<bool> {
    let Some(source) = handle_path(file)? else {
        return Ok(false);
    };
    match crate::files::native_publish::link(source.expose(), target, true) {
        Ok(()) => Ok(true),
        Err(Error::Io(ErrorKind::AlreadyExists)) => Err(Error::Io(ErrorKind::AlreadyExists)),
        Err(Error::Io(_)) => Ok(false),
        Err(error) => Err(error),
    }
}

/// DE: Windows: genau das offene Objekt per Handle umbenennen (ohne Ersetzen, atomar).
/// EN: Windows: rename exactly the open object via the handle (no replace, atomic).
#[cfg(windows)]
pub(crate) fn link_handle(file: &File, target: &Path) -> Result<bool> {
    match crate::files::native_publish::rename_handle(file, target, false) {
        Ok(()) => Ok(true),
        Err(Error::Io(ErrorKind::AlreadyExists)) => Err(Error::Io(ErrorKind::AlreadyExists)),
        Err(Error::Io(_)) => Ok(false),
        Err(error) => Err(error),
    }
}

/// DE: Andere Systeme: immer über den Namen. EN: Other systems: always via the name.
#[cfg(not(any(target_os = "linux", windows)))]
#[allow(clippy::unnecessary_wraps)] // DE/EN: gleiche Signatur wie unter Linux / same signature as on Linux
pub(crate) fn link_handle(_file: &File, _target: &Path) -> Result<bool> {
    Ok(false)
}

/// DE: Eigenen Temporärnamen freigeben (Windows über das Handle, da ohne „Löschen teilen“ offen).
/// EN: Release our own temporary name (Windows via the handle, as it is open without delete sharing).
pub(crate) fn release_name(temp: &Path, handle: &File) -> Result<()> {
    #[cfg(windows)]
    {
        let _ = temp;
        pqkeep_platform::delete_on_close(handle).map_err(Into::into)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = handle;
        crate::files::native_publish::remove_file(temp)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = handle;
        fs::remove_file(temp).map_err(Into::into)
    }
}

/// DE: Offenes Objekt `handle` (Name `from`) nach `to` umbenennen; `replace` ersetzt ein Ziel.
/// Windows per Handle, sonst über den Namen. EN: Rename the open object `handle` (name `from`)
/// to `to`; `replace` replaces a target. Windows via the handle, else via the name.
pub(crate) fn rename_handle(handle: &File, from: &Path, to: &Path, replace: bool) -> Result<()> {
    #[cfg(windows)]
    {
        let _ = from;
        crate::files::native_publish::rename_handle(handle, to, replace)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = handle;
        crate::files::native_publish::rename(from, to, replace)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = handle;
        if replace {
            fs::rename(from, to).map_err(Into::into)
        } else {
            rename_noreplace(from, to)
        }
    }
}

/// DE: Umbenennen ohne Ersetzen (Linux `renameat2(RENAME_NOREPLACE)`); wo das Dateisystem es nicht
/// kann: unter Linux Fehler statt rennendem Fallback. EN: Rename without replacing (Linux
/// `renameat2(RENAME_NOREPLACE)`); unsupported Linux kernels return an error, never replace.
pub(crate) fn rename_noreplace(from: &Path, to: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        crate::files::native_publish::rename(from, to, false)
    }
    #[cfg(windows)]
    {
        crate::files::native_publish::rename_directory(from, to)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        if fs::symlink_metadata(to).is_ok() {
            return Err(Error::Io(ErrorKind::AlreadyExists));
        }
        fs::rename(from, to).map_err(Into::into)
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
