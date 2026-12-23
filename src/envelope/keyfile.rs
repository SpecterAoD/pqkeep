//! Key file: create (only with `StrongPassphrase`), parse strictly and unlock with `Passphrase`.
//! JSON output and validation: `parse.rs`.

use sha3::{Digest, Sha3_256};

use super::encoding::hex_encode;
use super::format::Header;
use super::{Metadata, time};
use crate::crypto::kdf::{self, KdfParams};
use crate::crypto::protect::{self, ProtectedKey};
use crate::crypto::{KeyAlgorithm, SecretBytes};
use crate::security::{Passphrase, StrongPassphrase};
use crate::{Error, Result};

/// DE: Höchstgröße einer Schlüsseldatei. EN: Maximum size of a key file.
pub const MAX_FILE_BYTES: usize = 64 * 1024;
/// DE: Länge der Schlüssel-ID. EN: Length of the key ID.
pub const KEY_ID_LEN: usize = 32;

/// DE: Geschützter Schlüssel mit Metadaten (alle Felder öffentlich speicherbar).
/// EN: Protected key with metadata (all fields safe to store publicly).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyFile {
    pub(super) algorithm: KeyAlgorithm,
    pub(super) key_id: Vec<u8>,
    pub(super) created_utc: String,
    pub(super) metadata: Metadata,
    pub(super) public_key: Vec<u8>,
    pub(super) protected: ProtectedKey,
}

/// DE: Entsperrter Schlüssel. Das Geheimnis wird beim Drop genullt.
/// EN: Unlocked key. The secret is zeroed on drop.
pub struct UnlockedKey {
    /// DE: Algorithmus. EN: Algorithm.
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

fn derive_public(algorithm: KeyAlgorithm, secret: &[u8]) -> Result<Vec<u8>> {
    Ok(match algorithm {
        KeyAlgorithm::AgeHybrid => crate::crypto::age_key::public_from_seed(secret)?,
        KeyAlgorithm::PgpHybrid => crate::crypto::pgp_key::public_from_secret(secret)?,
    })
}

/// DE: Schlüssel-ID = SHA3-256 des öffentlichen Schlüssels. EN: Key ID = SHA3-256 of the public key.
pub(crate) fn fingerprint(public_key: &[u8]) -> Vec<u8> {
    Sha3_256::digest(public_key).to_vec()
}

/// Fresh key material: (secret, public key).
fn new_secret(algorithm: KeyAlgorithm) -> Result<(SecretBytes, Vec<u8>)> {
    Ok(match algorithm {
        KeyAlgorithm::AgeHybrid => crate::crypto::age_key::generate()?,
        KeyAlgorithm::PgpHybrid => crate::crypto::pgp_key::generate()?,
    })
}

impl KeyFile {
    /// DE: Erzeugt einen neuen Schlüssel und schützt ihn. EN: Generates and protects a new key.
    ///
    /// # Errors
    /// DE/EN: [`Error::InvalidInput`] (Metadaten / metadata), [`Error::KdfParams`], [`Error::Rng`].
    pub fn generate(
        passphrase: &StrongPassphrase,
        algorithm: KeyAlgorithm,
        metadata: &Metadata,
        params: &KdfParams,
    ) -> Result<Self> {
        let (secret, public_key) = new_secret(algorithm)?;
        Self::create(
            passphrase,
            algorithm,
            secret.expose(),
            &public_key,
            metadata,
            params,
        )
    }

    /// DE: Schützt vorhandenes Schlüsselmaterial; prüft, dass Seed und öffentlicher
    /// Schlüssel zusammenpassen.
    /// EN: Protects existing key material; checks that seed and public key match.
    ///
    /// # Errors
    /// DE/EN: [`Error::InvalidInput`], [`Error::KdfParams`], [`Error::Rng`].
    pub fn create(
        passphrase: &StrongPassphrase,
        algorithm: KeyAlgorithm,
        secret: &[u8],
        public_key: &[u8],
        metadata: &Metadata,
        params: &KdfParams,
    ) -> Result<Self> {
        let metadata = metadata.normalized()?;
        if derive_public(algorithm, secret)? != public_key {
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
        let protected = protect::protect(passphrase, algorithm, secret, params, &header.encode())?;
        Ok(Self {
            algorithm,
            key_id,
            created_utc,
            metadata,
            public_key: public_key.to_vec(),
            protected,
        })
    }

    /// DE: Entsperrt den Schlüssel und prüft ihn gegen den öffentlichen Schlüssel.
    /// EN: Unlocks the key and checks it against the public key.
    ///
    /// # Errors
    /// DE/EN: [`Error::Decrypt`] (falsche Passphrase/Manipulation / wrong passphrase/tampering),
    /// [`Error::KdfParams`], [`Error::InvalidInput`].
    pub fn unlock(&self, passphrase: &Passphrase) -> Result<UnlockedKey> {
        let secret = protect::unprotect(passphrase, &self.protected, &self.header().encode())?;
        self.finish(secret)
    }

    /// DE: Prüft das entschlüsselte Geheimnis gegen den öffentlichen Schlüssel.
    /// EN: Checks the decrypted secret against the public key.
    fn finish(&self, secret: SecretBytes) -> Result<UnlockedKey> {
        if derive_public(self.algorithm, secret.expose())? != self.public_key {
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

    /// DE: Algorithmus. EN: Algorithm.
    #[must_use]
    pub fn algorithm(&self) -> KeyAlgorithm {
        self.algorithm
    }

    /// DE: Schlüssel-ID (32 Byte). EN: Key ID (32 bytes).
    #[must_use]
    pub fn key_id(&self) -> &[u8] {
        &self.key_id
    }

    /// DE: Schlüssel-ID als Hex. EN: Key ID as hex.
    #[must_use]
    pub fn key_id_hex(&self) -> String {
        hex_encode(&self.key_id)
    }

    /// DE: Erstellungszeit (RFC 3339, UTC). EN: Creation time (RFC 3339, UTC).
    #[must_use]
    pub fn created_utc(&self) -> &str {
        &self.created_utc
    }

    /// DE: Metadaten (Klartext). EN: Metadata (plaintext).
    #[must_use]
    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    /// Public key.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// DE: KDF-Parameter. EN: KDF parameters.
    #[must_use]
    pub fn kdf_params(&self) -> KdfParams {
        self.protected.kdf
    }
}

/// DE: Plausible Salt-Länge. EN: Plausible salt length.
pub(crate) fn salt_len_ok(len: usize) -> bool {
    (kdf::MIN_SALT_LEN..=kdf::MAX_SALT_LEN).contains(&len)
}
