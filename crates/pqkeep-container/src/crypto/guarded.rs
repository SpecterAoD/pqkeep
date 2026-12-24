//! Runs provider calls through `secretrun::hardened::run` with PQKeep's own sizes. A failed setup is an error, never
//! an unprotected run.

use std::io::ErrorKind;

use secretrun::hardened::{self, HardenedError, Sizes};
use secretrun::secret_heap::{Plain, SecretHeapError};

use crate::{Error, Result};

/// AES-256-GCM (measured: about 3 KiB stack, 8 KiB heap).
pub const AEAD: Sizes = Sizes {
    stack_kib: 64,
    heap_kib: 64,
};
/// Key derivation and file processing of age and `OpenPGP`.
pub const FORMAT: Sizes = Sizes {
    stack_kib: 512,
    heap_kib: 4096,
};

/// Runs `f` hardened.
///
/// # Errors
/// Without the allocator [`Error::AllocatorMissing`], otherwise [`Error::MemoryLock`].
pub fn run<R: Plain>(sizes: Sizes, f: impl FnOnce() -> R) -> Result<R> {
    hardened::run(sizes, f).map_err(|e| match e {
        HardenedError::Heap(SecretHeapError::NotInstalled) => Error::AllocatorMissing,
        _ => Error::MemoryLock,
    })
}

/// DE: Ergebnis aus dem gesperrten Bereich, zeigerfrei kodiert: 0 ok, 1 Krypto, ab 2 E/A-Art.
/// EN: Result leaving the locked scope, pointer-free: 0 ok, 1 crypto, 2+ I/O kind.
pub type Outcome = u8;
/// Success.
pub const OK: Outcome = 0;
/// Failure of a cryptographic operation; the caller chooses the reported error.
pub const CRYPTO: Outcome = 1;
const KINDS: [ErrorKind; 10] = [
    ErrorKind::Other,
    // DE: Gesperrter Bereich voll (Anbieter mit `try_reserve`). EN: Locked region full (provider using `try_reserve`).
    ErrorKind::OutOfMemory,
    ErrorKind::StorageFull,
    ErrorKind::QuotaExceeded,
    ErrorKind::PermissionDenied,
    ErrorKind::AlreadyExists,
    ErrorKind::NotFound,
    ErrorKind::Interrupted,
    ErrorKind::UnexpectedEof,
    ErrorKind::WriteZero,
];

/// Encodes an I/O error by its kind.
#[must_use]
pub fn io(error: &std::io::Error) -> Outcome {
    let index = KINDS
        .iter()
        .position(|kind| *kind == error.kind())
        .unwrap_or(0);
    u8::try_from(index).map_or(2, |index| index + 2)
}

/// Runs `f` with [`FORMAT`] and decodes its outcome; `crypto` is the error for [`CRYPTO`].
///
/// # Errors
/// As [`run`] and [`outcome`].
pub fn protected(f: impl FnOnce() -> Outcome, crypto: Error) -> Result<()> {
    outcome(run(FORMAT, f)?, crypto)
}

/// Decodes an [`Outcome`]; `crypto` is the error for [`CRYPTO`].
///
/// # Errors
/// `crypto` for [`CRYPTO`], otherwise [`Error::Io`].
pub fn outcome(code: Outcome, crypto: Error) -> Result<()> {
    match code {
        OK => Ok(()),
        CRYPTO => Err(crypto),
        code => Err(Error::Io(KINDS[usize::from(code - 2)])),
    }
}

#[cfg(test)]
#[path = "guarded_tests.rs"]
mod tests;
