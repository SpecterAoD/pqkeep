//! Central error types. Error messages never contain secrets or input
//! data, only the kind of error and, where useful, a fixed field name.

use thiserror::Error as ThisError;

/// Result type of the library.
pub type Result<T> = std::result::Result<T, Error>;

/// All library errors. Messages are bilingual (DE / EN).
#[derive(Debug, ThisError, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Secret memory could not be locked; processing is refused.
    #[error("Geheimer Speicher konnte nicht gesperrt werden / secret memory could not be locked")]
    MemoryLock,
    /// `SecretAlloc` is not installed as the global allocator; processing is refused.
    #[error(
        "Allokator SecretAlloc fehlt (#[global_allocator] static A: SecretAlloc = SecretAlloc;) / allocator SecretAlloc missing (#[global_allocator] static A: SecretAlloc = SecretAlloc;)"
    )]
    AllocatorMissing,
    /// Invalid input; `field` is a fixed name, never the value.
    #[error("Ungültige Eingabe im Feld „{field}“ / invalid input in field '{field}'")]
    InvalidInput {
        /// Name of the field.
        field: &'static str,
    },

    /// Cryptographic operation failed (deliberately without details).
    #[error("Kryptografische Operation fehlgeschlagen / cryptographic operation failed")]
    Crypto,

    /// Decryption failed: wrong passphrase or
    /// tampered data. Deliberately indistinguishable.
    #[error(
        "Entschlüsselung fehlgeschlagen (falsche Passphrase oder manipulierte Daten) / decryption failed (wrong passphrase or tampered data)"
    )]
    Decrypt,

    /// KDF parameters outside the permitted bounds.
    #[error("KDF-Parameter unzulässig / KDF parameters not permitted")]
    KdfParams,

    /// Passphrase does not meet the rules.
    #[error("Passphrase zu schwach / passphrase too weak")]
    WeakPassphrase,

    /// Operating system provides no randomness.
    #[error("Zufallsquelle nicht verfügbar / random source unavailable")]
    Rng,

    /// Unsupported version or algorithm.
    #[error("Nicht unterstützt / unsupported")]
    Unsupported,

    /// I/O error; only the error kind, no path.
    #[error("Ein-/Ausgabefehler / I/O error: {0}")]
    Io(std::io::ErrorKind),

    /// Signature invalid: file changed, wrong key or
    /// tampered signature. Deliberately indistinguishable.
    #[error("Signatur ungültig / signature invalid")]
    InvalidSignature,
}

impl From<secretrun::memlock::LockError> for Error {
    fn from(_: secretrun::memlock::LockError) -> Self {
        Self::MemoryLock
    }
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        // A refusal for a foreign-writable directory from I/O helpers (#338) keeps its meaning.
        if err
            .get_ref()
            .and_then(|e| e.downcast_ref::<crate::fs_policy::SharedDirectory>())
            .is_some()
        {
            return Self::InvalidInput {
                field: "shared_directory",
            };
        }
        // Keep only the kind so that no paths end up in messages.
        Self::Io(err.kind())
    }
}
