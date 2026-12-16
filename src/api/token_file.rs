//! DE: Lesen der Token-Datei (#129). Der Hash ist nicht geheim, aber wer die Datei schreiben kann, setzt
//! einen eigenen Hash ein und erhält API-Zugang. Darum: Eigentümer eigenes Konto (oder root/SYSTEM/
//! Administratoren), kein Schreibrecht für andere – sonst `token_permissions`. Lesen durch andere bleibt erlaubt.
//! EN: Reading the token file (#129). The hash is not secret, but whoever can write the file plants their
//! own hash and gains API access. Hence: owner is the own account (or root/SYSTEM/Administrators), no
//! write access for others – else `token_permissions`. Reading by others stays allowed.

use std::fs::File;
use std::path::Path;

use crate::envelope::read_limited_from;
use crate::{Error, Result};

const REFUSED: Error = Error::InvalidInput {
    field: "token_permissions",
};

/// DE: Öffnet, prüft und liest die Token-Datei. EN: Opens, checks and reads the token file.
pub(super) fn read(path: &Path) -> Result<String> {
    let file = File::open(path)?;
    if !writable_only_by_owner(&file)? {
        return Err(REFUSED);
    }
    read_limited_from(file)
}

/// DE: Wie bei Ordnern: Die eigene private Gruppe zählt nicht als fremd (umask 002).
/// EN: As for directories: the own private group does not count as foreign (umask 002).
#[cfg(target_os = "linux")]
fn writable_only_by_owner(file: &File) -> Result<bool> {
    Ok(!crate::fs_policy::foreign_writable_file(file)?)
}

#[cfg(windows)]
fn writable_only_by_owner(file: &File) -> Result<bool> {
    let access = pqkeep_platform::file_access(file)?;
    Ok(!access.foreign_owner && !access.others_write)
}
