//! DE: Nur Passphrase-Schutz erneuern; Identität und Format bleiben unverändert.
//! EN: Renew only passphrase protection; identity and format stay unchanged.

use super::KeyFile;
use crate::crypto::kdf::KdfParams;
use crate::crypto::protect;
use crate::passphrase::{NewPassphrase, Passphrase};
use crate::{Error, Result};

impl KeyFile {
    /// Authenticates the old protection and rewraps the same secret; the format stays the same.
    /// `None` preserves the KDF parameters; `Some` must not reduce any component.
    ///
    /// # Errors
    /// DE/EN: [`Error::Decrypt`], [`Error::InvalidInput`] (`kdf_downgrade`),
    /// [`Error::KdfParams`], [`Error::Rng`], [`Error::Crypto`]. No I/O / keine Dateizugriffe.
    pub fn rekey(
        &self,
        old: &Passphrase,
        new: &impl NewPassphrase,
        params: Option<&KdfParams>,
    ) -> Result<Self> {
        let params = params.copied().unwrap_or(self.kdf_params());
        validate_params(&self.kdf_params(), &params)?;
        let opened = self.unlock(old)?;
        let header = self.header().encode();
        let secret = opened.secret().expose();
        let protected = protect::protect(new, self.algorithm, secret, &params, &header)?;
        // Do not use `create`: it generates a new timestamp.
        let mut rewrapped = self.clone();
        rewrapped.protected = protected;
        Ok(rewrapped)
    }
}

fn validate_params(old: &KdfParams, new: &KdfParams) -> Result<()> {
    new.validate()?;
    if new.memory_kib < old.memory_kib
        || new.iterations < old.iterations
        || new.parallelism < old.parallelism
    {
        return Err(Error::InvalidInput {
            field: "kdf_downgrade",
        });
    }
    Ok(())
}
