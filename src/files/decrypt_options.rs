//! DE: Optionen beim Entschlüsseln (#397): Archive mit Namen, die sich nur in der Groß-/Klein-
//! schreibung unterscheiden, nur ausdrücklich und nur auf einem Dateisystem, das sie trennt.
//! EN: Decryption options (#397): archives with names differing only in case, only explicitly and
//! only on a file system that keeps them apart.

use std::io::ErrorKind;
use std::path::Path;

use super::decrypt::{extract_dir, extract_file, open};
use super::format::Content;
use super::paths::PathSet;
use super::{Report, Unlock};
use crate::envelope::PublicKeyFile;
use crate::{Error, Result};

/// DE: Optionen beim Entschlüsseln; Standard = keine. EN: Decryption options; default = none.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecryptOptions {
    /// DE: Namen annehmen, die sich nur in der Groß-/Kleinschreibung unterscheiden (Archive aus
    /// Linux-Ordnern vor #397). Echte Doppelte bleiben ein Fehler; Ziele ohne Unterscheidung der
    /// Schreibweise werden abgewiesen.
    /// EN: Accept names differing only in case (archives from Linux directories before #397). True
    /// duplicates stay an error; targets that do not distinguish case are refused.
    pub case_sensitive: bool,
}

impl DecryptOptions {
    /// DE: Setzt [`Self::case_sensitive`]. EN: Sets [`Self::case_sensitive`].
    #[must_use]
    pub fn case_sensitive(mut self, yes: bool) -> Self {
        self.case_sensitive = yes;
        self
    }

    /// DE: Pfadprüfung für das Entpacken nach `root` (leerer eigener Temporärordner).
    /// EN: Path check for extracting into `root` (empty temporary directory of our own).
    pub(super) fn path_set(self, root: &Path) -> Result<PathSet> {
        if !self.case_sensitive {
            return Ok(PathSet::default());
        }
        ensure_case_sensitive(root)?;
        Ok(PathSet::case_sensitive())
    }
}

/// DE: Sonst würden Ordner, die sich nur in der Schreibweise unterscheiden, still zusammengelegt.
/// EN: Otherwise directories differing only in case would be merged silently.
fn ensure_case_sensitive(root: &Path) -> Result<()> {
    let probe = root.join("pqkeep-case");
    std::fs::create_dir(&probe)?;
    #[cfg(test)]
    let other = if crate::fs_test_switches::case_insensitive() {
        probe.clone()
    } else {
        root.join("PQKEEP-CASE")
    };
    #[cfg(not(test))]
    let other = root.join("PQKEEP-CASE");
    let found = std::fs::symlink_metadata(other);
    std::fs::remove_dir(&probe)?;
    match found {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
        Ok(_) => Err(Error::InvalidInput {
            field: "case_insensitive_target",
        }),
    }
}

/// DE: Wie [`super::decrypt_with`], zusätzlich mit Optionen.
/// EN: Like [`super::decrypt_with`], additionally with options.
///
/// # Errors
/// DE/EN: wie [`super::decrypt_with`] / as [`super::decrypt_with`]; [`Error::InvalidInput`]
/// `case_insensitive_target`.
pub fn decrypt_with_options(
    source: &Path,
    target: &Path,
    unlock: &Unlock<'_>,
    signer: Option<&PublicKeyFile>,
    options: DecryptOptions,
) -> Result<Report> {
    let (archive, content, check) = open(source, unlock, signer)?;
    match content {
        Content::File => extract_file(archive, target, check),
        Content::Directory => extract_dir(archive, target, check, options),
        Content::Stream => super::stream_v4::extract(archive.into_stream(), target, check),
    }
}
