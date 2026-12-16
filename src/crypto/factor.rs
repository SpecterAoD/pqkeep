//! DE: Faktordatei (Format v2, `docs/en/reference/V2_DRAFT.md`): genau 32 rohe Zufallsbytes, die als
//! Argon2id-Secret zusätzlich zur Passphrase nötig sind. Gelesen werden höchstens 33 Bytes und
//! nur reguläre Dateien (keine Links, Geräte, FIFOs); alles außer exakt 32 Bytes ist ein Fehler.
//! Linux: Rechte für Gruppe/andere oder ein fremder Eigentümer führen zur Ablehnung (D4).
//! Erzeugt wird nur auf ausdrücklichen Aufruf, ohne zu überschreiben (Linux 0600).
//! Windows: keine ACL-Prüfung ohne `unsafe` möglich (dokumentierte Grenze).
//!
//! EN: Factor file (format v2, `docs/en/reference/V2_DRAFT.md`): exactly 32 raw random bytes required as the
//! Argon2id secret in addition to the passphrase. At most 33 bytes are read, and only regular
//! files (no links, devices, FIFOs); anything but exactly 32 bytes is an error. Linux:
//! permissions for group/others or a foreign owner are rejected (D4). A file is only created on
//! explicit request, never overwriting (Linux 0600). Windows: no ACL check possible without
//! `unsafe` (documented limit).

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use crate::crypto::{SecretBytes, rng};
use crate::fsutil::{handle_of, open_new_secret, publish_no_overwrite, sync_dir, temp_path};
use crate::{Error, Result};

#[cfg(test)]
use crate::fault_io_tests::{Point, checkpoint};

/// DE: Länge der Faktordatei in Bytes. EN: Length of the factor file in bytes.
pub const FACTOR_LEN: usize = 32;

const FIELD: Error = Error::InvalidInput { field: "factor" };
const MODE: Error = Error::InvalidInput {
    field: "factor_permissions",
};

/// DE: Inhalt einer Faktordatei; wird beim Drop genullt. Kein `Debug`, `Clone` oder `Display`.
/// EN: Content of a factor file; zeroed on drop. No `Debug`, `Clone` or `Display`.
pub struct Factor(SecretBytes);

impl Factor {
    /// DE: Übernimmt genau 32 Bytes (z. B. aus einer anderen sicheren Quelle).
    /// EN: Takes exactly 32 bytes (e.g. from another safe source).
    ///
    /// # Errors
    /// DE/EN: [`Error::InvalidInput`] (`factor`) bei anderer Länge / for any other length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != FACTOR_LEN {
            return Err(FIELD);
        }
        Ok(Self(SecretBytes::from_slice(bytes)?))
    }

    /// DE: Liest eine Faktordatei. Der Pfad darf kein Link sein; geprüft wird die geöffnete
    /// Datei selbst (Art, Rechte, Eigentümer), nicht nur der Name.
    /// EN: Reads a factor file. The path must not be a link; the opened file itself is checked
    /// (type, permissions, owner), not just the name.
    ///
    /// # Errors
    /// DE/EN: [`Error::Io`] (fehlt, nicht lesbar / missing, unreadable), [`Error::InvalidInput`]
    /// mit `factor` (keine reguläre Datei, nicht genau 32 Bytes / not a regular file, not exactly
    /// 32 bytes) oder `factor_permissions` (zu offene Rechte / too open permissions).
    pub fn read(path: &Path) -> Result<Self> {
        if !fs::symlink_metadata(path)?.is_file() {
            return Err(FIELD);
        }
        #[cfg(test)]
        checkpoint(path, Point::BeforeOpen)?;
        // DE: Ein dazwischen gesetzter Link ist „keine reguläre Datei“ (#338 Teil 3).
        // EN: A link swapped in between is "not a regular file" (#338 part 3).
        let mut file = open_existing(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::InvalidInput {
                FIELD
            } else {
                Error::from(e)
            }
        })?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(FIELD);
        }
        if !permissions_ok(&file, &meta)? {
            return Err(MODE);
        }
        // DE: Ein Byte mehr als nötig lesen, um zu große Dateien zu erkennen.
        // EN: Read one byte more than needed to detect files that are too large.
        let mut buffer = SecretBytes::zeroed(FACTOR_LEN + 1)?;
        let mut filled = 0;
        while filled < buffer.len() {
            match file.read(&mut buffer.expose_mut()[filled..])? {
                0 => break,
                n => filled += n,
            }
        }
        Self::from_bytes(&buffer.expose()[..filled])
    }

    /// DE: Erzeugt eine neue Faktordatei mit 32 Bytes aus dem Zufallsgenerator des
    /// Betriebssystems. Ein vorhandenes Ziel wird nie überschrieben.
    /// EN: Creates a new factor file with 32 bytes from the operating system's random
    /// generator. An existing target is never overwritten.
    ///
    /// # Errors
    /// DE/EN: [`Error::Io`] (u. a. `AlreadyExists`), [`Error::Rng`], [`Error::InvalidInput`] (Pfad / path).
    pub fn create(path: &Path) -> Result<()> {
        if fs::symlink_metadata(path).is_ok() {
            return Err(Error::Io(std::io::ErrorKind::AlreadyExists));
        }
        // DE: Benannte Zwischendatei nur in nicht fremd beschreibbaren Ordnern (#338).
        // EN: Named staging only in directories that are not foreign-writable (#338).
        crate::fs_policy::ensure_unshared_parent(path)?;
        let bytes = rng::secret(FACTOR_LEN)?;
        let temp = temp_path(path)?;
        // DE: Nur nach eigenem Anlegen aufräumen; eine fremde Kollision gehört uns nicht.
        // EN: Clean up only after own creation; a foreign collision is not ours.
        let file = open_new_secret(&temp)?;
        let handle = handle_of(&file)?;
        let id = crate::fs_identity::Identity::of(&handle)?;
        // DE: Auf FAT gelten die Mount-Masken, nicht 0600 (Review #440). EN: On FAT the mount masks apply.
        let result = handle
            .metadata()
            .map_err(Error::from)
            .and_then(|meta| crate::fs_policy::ensure_private(&meta))
            .and_then(|()| write_and_publish(file, &handle, &temp, path, bytes.expose()));
        if result.is_err() {
            // DE: Aufräumen; Fehler hier sind zweitrangig. EN: Clean up; errors here are secondary.
            #[cfg(test)]
            if checkpoint(&temp, Point::BeforeRemoveFile).is_err() {
                return result;
            }
            crate::envelope::io::discard(&temp, &handle, id);
        }
        result
    }

    /// DE: Die 32 Bytes (nur für die Schlüsselableitung). EN: The 32 bytes (key derivation only).
    pub(crate) fn expose(&self) -> &[u8] {
        self.0.expose()
    }
}

fn write_and_publish(
    mut file: crate::fsutil::OutputFile,
    handle: &File,
    temp: &Path,
    path: &Path,
    data: &[u8],
) -> Result<()> {
    #[cfg(test)]
    checkpoint(temp, Point::AfterTempCreate)?;
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    publish_no_overwrite(temp, handle, path)?;
    sync_dir(path);
    Ok(())
}

/// DE: Öffnen ohne Link-Folgen; ein Link ergibt `InvalidInput`. EN: Open without following links;
/// a link yields `InvalidInput`.
fn open_existing(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // DE: O_NOFOLLOW: kein Link, auch wenn der Name nach der Prüfung getauscht wird.
        //     O_NONBLOCK: eine FIFO ohne Schreiber blockiert das Öffnen nicht.
        // EN: O_NOFOLLOW: no link, even if the name is swapped after the check.
        //     O_NONBLOCK: a FIFO without writer does not block opening.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    // DE: Windows: Reparse-Punkt selbst öffnen statt ihm zu folgen (#338 Teil 3). Nur
    //     FILE_FLAG_OPEN_REPARSE_POINT – ohne BACKUP_SEMANTICS, das nur Ordner brauchen und das mit
    //     Sicherungsrechten Zugriffsprüfungen umgehen kann.
    // EN: Windows: open the reparse point itself instead of following it (#338 part 3). Only
    //     FILE_FLAG_OPEN_REPARSE_POINT – without BACKUP_SEMANTICS, which only directories need and
    //     which can bypass access checks with backup privileges.
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000);
    }
    match options.open(path) {
        #[cfg(target_os = "linux")]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            Err(std::io::ErrorKind::InvalidInput.into())
        }
        Err(e) => Err(e),
        Ok(file) => {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                // DE/EN: FILE_ATTRIBUTE_REPARSE_POINT
                if file.metadata()?.file_attributes() & 0x400 != 0 {
                    return Err(std::io::ErrorKind::InvalidInput.into());
                }
            }
            Ok(file)
        }
    }
}

/// DE: Rechte und Eigentümer (Linux). EN: Permissions and owner (Linux).
#[cfg(target_os = "linux")]
// DE: Maske 0o077 (Gruppe/andere) ist lesbarer als `trailing_zeros`. EN: Mask is clearer.
#[allow(clippy::verbose_bit_mask, clippy::unnecessary_wraps)]
fn permissions_ok(_file: &File, meta: &Metadata) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let euid = rustix::process::geteuid().as_raw();
    // DE: Offene Rechte (z. B. FAT ohne wirksame Rechte) nur mit ausdrücklicher Freigabe wie beim Anlegen
    // (#412); der Eigentümer bleibt immer Pflicht.
    // EN: Open permissions (e.g. FAT without effective permissions) only with explicit opt-in as on creation
    // (#412); the owner check always applies.
    let private = meta.mode() & 0o077 == 0;
    Ok((private || crate::fs_policy::unprotected_allowed())
        && (meta.uid() == euid || meta.uid() == 0))
}

/// DE: Zugriffsliste und Eigentümer (Windows, #129), gleiche Regel wie Linux: andere Konten ohne Zugriff
/// (sonst nur mit Freigabe, z. B. FAT), Eigentümer immer das eigene Konto, SYSTEM oder Administratoren.
/// EN: Access list and owner (Windows, #129), same rule as Linux: no access for other accounts (else
/// only with opt-in, e.g. FAT), owner always the own account, SYSTEM or Administrators.
#[cfg(windows)]
fn permissions_ok(file: &File, _meta: &Metadata) -> Result<bool> {
    let access = pqkeep_platform::file_access(file)?;
    Ok(!access.foreign_owner && (access.private() || crate::fs_policy::unprotected_allowed()))
}

#[cfg(test)]
#[path = "factor_cleanup_owner_tests.rs"]
mod cleanup_owner_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "factor_412_tests.rs"]
mod factor_412_tests;
