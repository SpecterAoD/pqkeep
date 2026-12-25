//! Central error types. Error messages never contain secrets or input
//! data, only the kind of error and, where useful, a fixed field name.

use thiserror::Error as ThisError;

/// Result type of the library.
pub type Result<T> = std::result::Result<T, Error>;

/// All library errors.
#[derive(Debug, ThisError, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Secret memory could not be locked; processing is refused.
    #[error("secret memory could not be locked")]
    MemoryLock,
    /// `SecretAlloc` is not installed as the global allocator; processing is refused.
    #[error(
        "allocator SecretAlloc missing (#[global_allocator] static A: SecretAlloc = SecretAlloc::system();)"
    )]
    AllocatorMissing,
    /// Invalid input; `field` is a fixed name, never the value.
    #[error("invalid input in field '{field}'")]
    InvalidInput {
        /// Name of the field.
        field: &'static str,
    },

    /// Cryptographic operation failed (deliberately without details).
    #[error("cryptographic operation failed")]
    Crypto,

    /// Decryption failed: wrong passphrase or
    /// tampered data. Deliberately indistinguishable.
    #[error("decryption failed (wrong passphrase or tampered data)")]
    Decrypt,

    /// KDF parameters outside the permitted bounds.
    #[error("KDF parameters not permitted")]
    KdfParams,

    /// Passphrase does not meet the rules.
    #[error("passphrase too weak")]
    WeakPassphrase,

    /// Operating system provides no randomness.
    #[error("random source unavailable")]
    Rng,

    /// Unsupported version or algorithm.
    #[error("unsupported")]
    Unsupported,

    /// I/O error; only the error kind, no path.
    #[error("I/O error: {0}")]
    Io(std::io::ErrorKind),

    /// Signature invalid: file changed, wrong key or
    /// tampered signature. Deliberately indistinguishable.
    #[error("signature invalid")]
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
