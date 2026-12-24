//! Encrypted file snapshot with explicit rekey output and backup.

use std::path::{Path, PathBuf};

use super::rekey_paths;
use super::{FileWarning, KeyFile, Overwrite, io};
use crate::crypto::KeyAlgorithm;
use crate::crypto::kdf::KdfParams;
use crate::passphrase::{NewPassphrase, Passphrase};
use crate::{Error, Result};

/// Explicit target. Existing unrelated outputs/backups are never replaced.
pub struct RekeyOptions<'a> {
    /// New file or explicit source path.
    pub output: &'a Path,
    /// New backup; required for replacement.
    pub backup: Option<&'a Path>,
    /// Yes only authorizes replacing the source path.
    pub overwrite: Overwrite,
    /// None preserves KDF; Some cannot reduce it.
    pub params: Option<KdfParams>,
}

impl<'a> RekeyOptions<'a> {
    /// New output without overwriting, preserving existing KDF parameters.
    #[must_use]
    pub fn new(output: &'a Path) -> Self {
        Self {
            output,
            backup: None,
            overwrite: Overwrite::No,
            params: None,
        }
    }
}

/// Validated regular encrypted-key snapshot. No process lock/CAS: directories must be
/// trusted and have only one writer. See `docs/KEYS.md`.
pub struct RekeyFile {
    path: PathBuf,
    original: String,
    key: KeyFile,
    warnings: Vec<FileWarning>,
}

impl RekeyFile {
    /// Bounded read, no final links/devices.
    ///
    /// # Errors
    /// [`Error::Io`], [`Error::InvalidInput`], [`Error::Unsupported`], [`Error::KdfParams`].
    pub fn open(path: &Path, known: &[KeyAlgorithm]) -> Result<Self> {
        let path = rekey_paths::resolve(path)?;
        let (original, warnings) = rekey_paths::read(&path)?;
        let key = KeyFile::from_json(&original, known)?;
        Ok(Self {
            path,
            original,
            key,
            warnings,
        })
    }

    /// Protected key, no plaintext secret.
    #[must_use]
    pub fn key(&self) -> &KeyFile {
        &self.key
    }

    /// Permission warnings as with normal loading.
    #[must_use]
    pub fn warnings(&self) -> &[FileWarning] {
        &self.warnings
    }

    /// Check targets before input, no writes.
    ///
    /// # Errors
    /// [`Error::Io`], [`Error::InvalidInput`] (`rekey_backup`, `rekey_file`).
    pub fn check(&self, options: &RekeyOptions<'_>) -> Result<()> {
        rekey_paths::targets(&self.path, options).map(|_| ())
    }

    /// Authenticate/rewrap first, then publish backup and complete output.
    ///
    /// # Errors
    /// [`KeyFile::rekey`] errors, [`Error::Io`], [`Error::InvalidInput`] (`rekey_changed`,
    /// `rekey_backup`, `rekey_file`). After commit an error may leave a complete new key + backup.
    pub fn write(
        &self,
        options: &RekeyOptions<'_>,
        old: &Passphrase,
        new: &impl NewPassphrase,
    ) -> Result<()> {
        let targets = rekey_paths::targets(&self.path, options)?;
        let key = self.key.rekey(old, new, options.params.as_ref())?;
        let json = key.to_json()?;
        self.unchanged()?;
        if let Some(backup) = &targets.backup {
            io::write_atomic_strict(backup, self.original.as_bytes())?;
        }
        self.unchanged()?;
        if targets.in_place {
            io::write_secret(&targets.output, json.as_bytes(), Overwrite::Yes)
        } else {
            io::write_atomic_strict(&targets.output, json.as_bytes())
        }
    }

    fn unchanged(&self) -> Result<()> {
        if rekey_paths::read(&self.path)?.0 != self.original {
            return Err(Error::InvalidInput {
                field: "rekey_changed",
            });
        }
        Ok(())
    }
}
