//! DE: Dateizugriff: Lesen mit Größengrenze und Rechteprüfung (Linux), atomares
//! Schreiben über eine Temporärdatei im Zielordner. Ohne Überschreiben wird per
//! `hard_link` veröffentlicht (scheitert atomar, wenn das Ziel existiert), mit
//! ausdrücklichem Überschreiben per `rename`. Linux: Rechte 0600, fsync von Datei
//! und Ordner. Windows: Standard-ACL des Zielordners (Benutzerprofil empfohlen).
//!
//! EN: File access: reading with a size limit and permission check (Linux),
//! atomic writing via a temporary file in the target directory. Without
//! overwriting, publishing uses `hard_link` (fails atomically if the target
//! exists); with explicit overwriting, `rename`. Linux: mode 0600, fsync of file
//! and directory. Windows: default ACL of the target directory (user profile recommended).

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use super::keyfile::{KeyFile, MAX_FILE_BYTES};
use super::public::PublicKeyFile;
use crate::fs_identity::{Identity, is_own, release_name, rename_handle, replaced, verify};
use crate::fsutil::{
    OutputFile, handle_of, open_new, open_new_secret, publish_no_overwrite,
    publish_no_overwrite_strict, sync_dir, temp_path,
};
use crate::security::Lang;
use crate::{Error, Result};

#[cfg(test)]
use crate::fault_io_tests::{Point, checkpoint};

/// DE: Hinweis beim Laden (kein Fehler). EN: Warning when loading (not an error).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileWarning {
    /// DE: Datei ist für Gruppe/andere lesbar (Linux). EN: File readable by group/others (Linux).
    PermissiveMode {
        /// DE: Rechtebits. EN: Permission bits.
        mode: u32,
    },
    /// DE: Andere Konten haben Zugriff laut Zugriffsliste, oder der Datenträger hat keine (Windows, #129).
    /// EN: Other accounts have access per the access list, or the volume has none (Windows, #129).
    PermissiveAcl,
}

impl FileWarning {
    /// DE: Meldung. EN: Message.
    #[must_use]
    pub fn message(&self, lang: Lang) -> String {
        match (self, lang) {
            (Self::PermissiveMode { mode }, Lang::De) => {
                format!("Datei ist für andere lesbar (Rechte {mode:o}); empfohlen: chmod 600")
            }
            (Self::PermissiveMode { mode }, Lang::En) => {
                format!("file is readable by others (mode {mode:o}); recommended: chmod 600")
            }
            (Self::PermissiveAcl, Lang::De) => {
                "Datei ist für andere Konten zugänglich (Zugriffsliste); \
                 empfohlen: nur das eigene Konto, SYSTEM und Administratoren berechtigen"
                    .to_owned()
            }
            (Self::PermissiveAcl, Lang::En) => {
                "file is accessible to other accounts (access list); \
                 recommended: grant only the own account, SYSTEM and Administrators"
                    .to_owned()
            }
        }
    }
}

/// DE: Schreiben ohne/mit Überschreiben. EN: Write without/with overwriting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overwrite {
    /// DE: Vorhandenes Ziel → Fehler. EN: Existing target → error.
    No,
    /// DE: Vorhandenes Ziel wird ersetzt (nach Bestätigung durch den Nutzer).
    /// EN: Existing target is replaced (after user confirmation).
    Yes,
}

/// DE: Speichert die Schlüsseldatei atomar. EN: Saves the key file atomically.
///
/// # Errors
/// DE/EN: [`Error::Io`] (u. a. `AlreadyExists`), [`Error::Rng`].
pub fn save(key: &KeyFile, path: &Path, overwrite: Overwrite) -> Result<()> {
    write_secret(path, key.to_json()?.as_bytes(), overwrite)
}

/// DE: Lädt und prüft eine Schlüsseldatei; liefert Hinweise (z. B. zu offene Rechte).
/// EN: Loads and validates a key file; returns warnings (e.g. permissive mode).
///
/// # Errors
/// DE/EN: [`Error::Io`], [`Error::InvalidInput`], [`Error::Unsupported`], [`Error::KdfParams`].
pub fn load(path: &Path) -> Result<(KeyFile, Vec<FileWarning>)> {
    let file = File::open(path)?;
    let warnings = permission_warnings(&file)?;
    let mut text = String::new();
    // DE: Höchstens Grenze + 1 lesen (kein TOCTOU über die Dateigröße).
    // EN: Read at most limit + 1 (no TOCTOU via the file size).
    let limit = u64::try_from(MAX_FILE_BYTES + 1).unwrap_or(u64::MAX);
    file.take(limit)
        .read_to_string(&mut text)
        .map_err(|_| Error::InvalidInput { field: "file" })?;
    Ok((KeyFile::from_json(&text)?, warnings))
}

/// DE: Speichert eine öffentliche Schlüsseldatei atomar. EN: Saves a public key file atomically.
///
/// # Errors
/// DE/EN: [`Error::Io`] (u. a. `AlreadyExists`).
pub fn save_public(key: &PublicKeyFile, path: &Path, overwrite: Overwrite) -> Result<()> {
    write_atomic(path, key.to_json()?.as_bytes(), overwrite)
}

/// DE: Lädt eine öffentliche Schlüsseldatei. EN: Loads a public key file.
///
/// # Errors
/// DE/EN: [`Error::Io`], [`Error::InvalidInput`], [`Error::Unsupported`].
pub fn load_public(path: &Path) -> Result<PublicKeyFile> {
    PublicKeyFile::from_json(&read_limited(path)?)
}

/// DE: Liest höchstens 64 KiB + 1 als Text. EN: Reads at most 64 KiB + 1 as text.
///
/// # Errors
/// DE/EN: [`Error::Io`], [`Error::InvalidInput`] (`file`).
pub fn read_limited(path: &Path) -> Result<String> {
    read_limited_from(File::open(path)?)
}

/// DE: Wie [`read_limited`], aber aus einer bereits geprüften Datei. EN: Like [`read_limited`], from a checked file.
pub(crate) fn read_limited_from(file: File) -> Result<String> {
    let mut text = String::new();
    let limit = u64::try_from(MAX_FILE_BYTES + 1).unwrap_or(u64::MAX);
    file.take(limit)
        .read_to_string(&mut text)
        .map_err(|_| Error::InvalidInput { field: "file" })?;
    Ok(text)
}

#[cfg(unix)]
pub(super) fn permission_warnings(file: &File) -> Result<Vec<FileWarning>> {
    use std::os::unix::fs::PermissionsExt;
    let mode = file.metadata()?.permissions().mode() & 0o777;
    // DE: Maske ist lesbarer als `trailing_zeros`. EN: The mask is clearer than `trailing_zeros`.
    #[allow(clippy::verbose_bit_mask)]
    Ok(if mode & 0o077 == 0 {
        Vec::new()
    } else {
        vec![FileWarning::PermissiveMode { mode }]
    })
}

#[cfg(windows)]
pub(super) fn permission_warnings(file: &File) -> Result<Vec<FileWarning>> {
    Ok(if pqkeep_platform::file_access(file)?.private() {
        Vec::new()
    } else {
        vec![FileWarning::PermissiveAcl]
    })
}

/// DE: Schreibt `data` atomar nach `path`. EN: Writes `data` atomically to `path`.
///
/// # Errors
/// DE/EN: [`Error::Io`] (u. a. `AlreadyExists` ohne Überschreiben / without overwrite).
pub fn write_atomic(path: &Path, data: &[u8], overwrite: Overwrite) -> Result<()> {
    write_atomic_inner(path, data, overwrite, false, false)
}

/// DE: Wie [`write_atomic`] für geheime Schlüsseldateien: abgelehnt, wenn andere die Datei lesen
/// könnten (FAT-Masken, Review #440). EN: Like [`write_atomic`] for secret key files: refused if
/// others could read the file (FAT masks, review #440).
pub(super) fn write_secret(path: &Path, data: &[u8], overwrite: Overwrite) -> Result<()> {
    write_atomic_inner(path, data, overwrite, false, true)
}

/// DE: Neue Rekey-Ausgabe/Sicherung (geheim), ohne FAT-Fallback. EN: New rekey output/backup
/// (secret), no FAT fallback.
pub(super) fn write_atomic_strict(path: &Path, data: &[u8]) -> Result<()> {
    write_atomic_inner(path, data, Overwrite::No, true, true)
}

fn write_atomic_inner(
    path: &Path,
    data: &[u8],
    overwrite: Overwrite,
    strict: bool,
    secret: bool,
) -> Result<()> {
    let temp = temp_path(path)?;
    write_temp(&temp, path, data, overwrite, (strict, secret))
}

fn write_temp(
    temp: &Path,
    path: &Path,
    data: &[u8],
    overwrite: Overwrite,
    (strict, secret): (bool, bool),
) -> Result<()> {
    // DE: Benannte Zwischendatei und Ersetzen nur in nicht fremd beschreibbaren Ordnern (#338).
    // EN: Named staging and replacing only in directories that are not foreign-writable (#338).
    crate::fs_policy::ensure_unshared_parent(path)?;
    // DE: Cleanup erst nach erfolgreichem create_new: Kollisionen gehören uns nicht.
    // EN: Only clean up after successful create_new: collisions are not our files.
    let file = if secret {
        open_new_secret(temp)?
    } else {
        open_new(temp)?
    };
    let handle = handle_of(&file)?;
    let id = Identity::of(&handle)?;
    let private = |()| {
        if secret {
            crate::fs_policy::ensure_private(&handle.metadata()?)
        } else {
            Ok(())
        }
    };
    let result = private(())
        .and_then(|()| write_and_publish(file, &handle, temp, path, data, overwrite, strict));
    if result.is_err() {
        // DE: Aufräumen; Fehler hier sind zweitrangig. EN: Clean up; errors here are secondary.
        #[cfg(test)]
        if checkpoint(temp, Point::BeforeRemoveFile).is_err() {
            return result;
        }
        discard(temp, &handle, id);
    }
    result
}

/// DE: Entfernt nur das eigene, noch offene Objekt: Windows über das Handle (ohne „Löschen teilen“
/// geöffnet, also nicht austauschbar), sonst über den Namen im nicht fremd beschreibbaren Ordner.
/// EN: Removes only our own, still open object: Windows via the handle (opened without delete
/// sharing, so it cannot be swapped), else by name in a directory that is not foreign-writable.
pub(crate) fn discard(temp: &Path, handle: &File, id: Identity) {
    if is_own(temp, id) {
        let _ = release_name(temp, handle);
    }
}

#[cfg(test)]
#[path = "io_owner_tests.rs"]
mod owner_tests;
#[cfg(all(test, target_os = "linux"))]
#[path = "io_race_338_tests.rs"]
mod race_338_tests;
#[cfg(all(test, windows))]
#[path = "io_windows_338_tests.rs"]
mod windows_338_tests;

fn write_and_publish(
    mut file: OutputFile,
    handle: &File,
    temp: &Path,
    path: &Path,
    data: &[u8],
    overwrite: Overwrite,
    strict: bool,
) -> Result<()> {
    #[cfg(test)]
    checkpoint(temp, Point::AfterTempCreate)?;
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    match overwrite {
        Overwrite::Yes => {
            let id = Identity::of(handle)?;
            #[cfg(test)]
            checkpoint(temp, Point::BeforePublish)?;
            #[cfg(test)]
            checkpoint(temp, Point::BeforeRename)?;
            // DE: Nur das eigene Objekt umbenennen und danach prüfen (#338).
            // EN: Only rename our own object and verify afterwards (#338).
            if !is_own(temp, id) {
                return Err(replaced().into());
            }
            rename_handle(handle, temp, path, true)?;
            #[cfg(test)]
            checkpoint(path, Point::AfterPublish)?;
            // DE: FAT kann die ID beim Rename ändern; aktuelle Handle-ID prüfen.
            // EN: FAT may change the ID on rename; verify the live handle's current ID.
            verify(path, Identity::of(handle)?)?;
        }
        Overwrite::No if strict => publish_no_overwrite_strict(temp, handle, path)?,
        Overwrite::No => publish_no_overwrite(temp, handle, path)?,
    }
    sync_dir(path);
    Ok(())
}
