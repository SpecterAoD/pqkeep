//! Description of a kind of private key. The container only knows this description; age and `OpenPGP` provide
//! one each.

use crate::crypto::SecretBytes;
use crate::{Error, Result};

/// Derives the public key from the secret.
type DerivePublic = fn(&SecretBytes) -> Result<Vec<u8>>;

/// Algorithm of a protected private key.
#[derive(Clone, Copy)]
pub struct KeyAlgorithm {
    id: &'static str,
    secret_len: usize,
    public_key_len: usize,
    derive_public: DerivePublic,
}

impl KeyAlgorithm {
    /// Describes an algorithm. `id` is authenticated in every key file and must never change.
    #[must_use]
    pub const fn new(
        id: &'static str,
        secret_len: usize,
        public_key_len: usize,
        derive_public: DerivePublic,
    ) -> Self {
        Self {
            id,
            secret_len,
            public_key_len,
            derive_public,
        }
    }

    /// Stable identifier (authenticated as AAD).
    #[must_use]
    pub fn id(self) -> &'static str {
        self.id
    }

    /// Looks up an identifier among the `known` algorithms.
    ///
    /// # Errors
    /// [`Error::Unsupported`] for unknown identifiers.
    pub fn from_id(id: &str, known: &[Self]) -> Result<Self> {
        known
            .iter()
            .find(|a| a.id == id)
            .copied()
            .ok_or(Error::Unsupported)
    }

    /// Public key length in bytes.
    #[must_use]
    pub fn public_key_len(self) -> usize {
        self.public_key_len
    }

    /// Length of the stored secret (seed or key) in bytes.
    #[must_use]
    pub fn secret_len(self) -> usize {
        self.secret_len
    }

    /// Public key of `secret`.
    ///
    /// # Errors
    /// Wrong length, invalid material or memory lock.
    pub fn public_from_secret(self, secret: &SecretBytes) -> Result<Vec<u8>> {
        (self.derive_public)(secret)
    }
}

impl PartialEq for KeyAlgorithm {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for KeyAlgorithm {}

impl std::fmt::Debug for KeyAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("KeyAlgorithm").field(&self.id).finish()
    }
}
