//! Key file: create (only with a `NewPassphrase`), parse strictly and unlock with `Passphrase`.
//! JSON output and validation: `parse.rs`.

use sha3::{Digest, Sha3_256};

use super::encoding::hex_encode;
use super::format::Header;
use super::{Metadata, time};
use crate::crypto::kdf::{self, KdfParams};
use crate::crypto::protect::{self, ProtectedKey};
use crate::crypto::{KeyAlgorithm, SecretBytes, rng};
use crate::passphrase::{NewPassphrase, Passphrase};
use crate::{Error, Result};

/// Maximum size of a key file.
pub const MAX_FILE_BYTES: usize = 64 * 1024;
/// Length of the key ID.
pub const KEY_ID_LEN: usize = 32;

/// Protected key with metadata (all fields safe to store publicly).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFile {
    pub(super) algorithm: KeyAlgorithm,
    pub(super) key_id: Vec<u8>,
    pub(super) created_utc: String,
    pub(super) metadata: Metadata,
    pub(super) public_key: Vec<u8>,
    pub(super) protected: ProtectedKey,
}

/// Unlocked key. The secret is zeroed on drop.
pub struct UnlockedKey {
    /// Algorithm.
    pub algorithm: KeyAlgorithm,
    /// Public key.
    pub public_key: Vec<u8>,
    pub(super) secret: SecretBytes,
}

impl UnlockedKey {
    /// The stored secret.
    #[must_use]
    pub fn secret(&self) -> &SecretBytes {
        &self.secret
    }
}

/// Key ID = SHA3-256 of the public key.
pub(crate) fn fingerprint(public_key: &[u8]) -> Vec<u8> {
    Sha3_256::digest(public_key).to_vec()
}

impl KeyFile {
    /// Generates and protects a new key.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] (metadata), [`Error::KdfParams`], [`Error::Rng`].
    pub fn generate(
        passphrase: &impl NewPassphrase,
        algorithm: KeyAlgorithm,
        metadata: &Metadata,
        params: &KdfParams,
    ) -> Result<Self> {
        let secret = rng::secret(algorithm.secret_len())?;
        let public_key = algorithm.public_from_secret(&secret)?;
        Self::create(
            passphrase,
            algorithm,
            &secret,
            &public_key,
            metadata,
            params,
        )
    }

    /// Protects existing key material; checks that seed and public key match.
    ///
    /// # Errors
    /// [`Error::InvalidInput`], [`Error::KdfParams`], [`Error::Rng`].
    pub fn create(
        passphrase: &impl NewPassphrase,
        algorithm: KeyAlgorithm,
        secret: &SecretBytes,
        public_key: &[u8],
        metadata: &Metadata,
        params: &KdfParams,
    ) -> Result<Self> {
        let metadata = metadata.normalized()?;
        if algorithm.public_from_secret(secret)? != public_key {
            return Err(Error::InvalidInput {
                field: "public_key",
            });
        }
        let key_id = fingerprint(public_key);
        let created_utc = time::now_rfc3339();
        let header = Header {
            key_id: &key_id,
            created_utc: &created_utc,
            metadata: &metadata,
            public_key,
        };
        let protected = protect::protect(
            passphrase,
            algorithm,
            secret.expose(),
            params,
            &header.encode(),
        )?;
        Ok(Self {
            algorithm,
            key_id,
            created_utc,
            metadata,
            public_key: public_key.to_vec(),
            protected,
        })
    }

    /// Unlocks the key and checks it against the public key.
    ///
    /// # Errors
    /// [`Error::Decrypt`] (wrong passphrase or tampering),
    /// [`Error::KdfParams`], [`Error::InvalidInput`].
    pub fn unlock(&self, passphrase: &Passphrase) -> Result<UnlockedKey> {
        let secret = protect::unprotect(passphrase, &self.protected, &self.header().encode())?;
        self.finish(secret)
    }

    /// Checks the decrypted secret against the public key.
    fn finish(&self, secret: SecretBytes) -> Result<UnlockedKey> {
        if self.algorithm.public_from_secret(&secret)? != self.public_key {
            return Err(Error::InvalidInput {
                field: "public_key",
            });
        }
        Ok(UnlockedKey {
            algorithm: self.algorithm,
            public_key: self.public_key.clone(),
            secret,
        })
    }

    pub(super) fn header(&self) -> Header<'_> {
        Header {
            key_id: &self.key_id,
            created_utc: &self.created_utc,
            metadata: &self.metadata,
            public_key: &self.public_key,
        }
    }

    /// Algorithm.
    #[must_use]
    pub fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    /// Key ID (32 bytes).
    #[must_use]
    pub fn key_id(&self) -> &[u8] {
        &self.key_id
    }

    /// Key ID as hex.
    #[must_use]
    pub fn key_id_hex(&self) -> String {
        hex_encode(&self.key_id)
    }

    /// Creation time (RFC 3339, UTC).
    #[must_use]
    pub fn created_utc(&self) -> &str {
        &self.created_utc
    }

    /// Metadata (plaintext).
    #[must_use]
    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    /// Public key.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// KDF parameters.
    #[must_use]
    pub fn kdf_params(&self) -> KdfParams {
        self.protected.kdf
    }
}

/// Plausible salt length.
pub(crate) fn salt_len_ok(len: usize) -> bool {
    (kdf::MIN_SALT_LEN..=kdf::MAX_SALT_LEN).contains(&len)
}
