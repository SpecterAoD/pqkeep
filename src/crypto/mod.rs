//! Core cryptography: key protection with Argon2id and AES-256-GCM, and the secrets of the hybrid
//! age and `OpenPGP` keys. Cryptographic logic lives only here.

pub mod aead;
pub mod age_key;
pub mod kdf;
pub mod pgp_key;
#[cfg(test)]
mod pgp_key_tests;
pub mod protect;
pub mod rng;
mod secret;
pub(crate) mod secret_buffer;
pub(crate) mod secret_state;
pub(crate) mod secret_workspace;

pub use secret::SecretBytes;

use crate::{Error, Result};

/// DE: Algorithmus eines geschützten privaten Schlüssels.
/// EN: Algorithm of a protected private key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    /// DE: Hybride age-Identität `mlkem768x25519` (X-Wing-Seed), nur für `pqkeep age` (#478).
    /// EN: Hybrid age identity `mlkem768x25519` (X-Wing seed), only for `pqkeep age` (#478).
    AgeHybrid,
    /// DE: `OpenPGP`-Schlüssel nach RFC 9980 (ML-DSA-65+Ed25519, ML-KEM-768+X25519), nur für `pqkeep pgp` (#479).
    /// EN: RFC 9980 `OpenPGP` key (ML-DSA-65+Ed25519, ML-KEM-768+X25519), only for `pqkeep pgp` (#479).
    PgpHybrid,
}

/// All algorithms in fixed order.
pub const ALL_ALGORITHMS: [KeyAlgorithm; 2] = [KeyAlgorithm::AgeHybrid, KeyAlgorithm::PgpHybrid];

impl KeyAlgorithm {
    /// DE: Stabiler Bezeichner (wird mitauthentifiziert, nie ändern).
    /// EN: Stable identifier (authenticated as AAD, never change).
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::AgeHybrid => "AGE-MLKEM768X25519",
            Self::PgpHybrid => "PGP-MLDSA65ED25519-MLKEM768X25519",
        }
    }

    /// DE: Gegenstück zu [`KeyAlgorithm::id`].
    /// EN: Inverse of [`KeyAlgorithm::id`].
    ///
    /// # Errors
    /// DE/EN: [`Error::Unsupported`] bei unbekanntem Bezeichner / for unknown identifiers.
    pub fn from_id(id: &str) -> Result<Self> {
        ALL_ALGORITHMS
            .into_iter()
            .find(|a| a.id() == id)
            .ok_or(Error::Unsupported)
    }

    /// Public key length in bytes.
    #[must_use]
    pub fn public_key_len(self) -> usize {
        match self {
            Self::AgeHybrid => age_key::PUBLIC_LEN,
            Self::PgpHybrid => pgp_key::PUBLIC_LEN,
        }
    }

    /// DE: Länge des gespeicherten Geheimnisses (Seed bzw. Schlüssel) in Bytes.
    /// EN: Length of the stored secret (seed or key) in bytes.
    #[must_use]
    pub fn secret_len(self) -> usize {
        match self {
            Self::AgeHybrid => age_key::SEED_LEN,
            Self::PgpHybrid => pgp_key::SECRET_LEN,
        }
    }
}

#[cfg(test)]
#[path = "hash_workspace_tests.rs"]
mod hash_workspace_tests;
#[cfg(test)]
#[path = "lattice_codec_tests.rs"]
mod lattice_codec_tests;
#[cfg(test)]
#[path = "secret_buffer_tests.rs"]
mod secret_buffer_tests;
