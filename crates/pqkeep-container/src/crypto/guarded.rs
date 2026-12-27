//! Runs provider calls through `secretrun::run` with PQKeep's own sizes and creates the secret buffers. Without
//! protected memory both return an error, never an unprotected result.

use std::io::ErrorKind;
use std::sync::atomic::{AtomicBool, Ordering};

use secretrun::{Input, Limits, Public, Returned, SecretBytes, SecretWorkspace};

use crate::{Error, Result};

/// AES-256-GCM (measured: about 3 KiB stack, 8 KiB heap).
pub const AEAD: Limits = Limits::kib(64, 64);
/// Key derivation and file processing of age and `OpenPGP`.
pub const FORMAT: Limits = Limits::kib(512, 4096);

/// Choice of the program for all calls and buffers, see [`allow_without_secretmem`].
static MLOCK_ALLOWED: AtomicBool = AtomicBool::new(false);

/// Permits weaker memory (`mlock`) for all calls and buffers if `memfd_secret` is missing or its quota is insufficient
/// ([`Limits::allow_mlock`]). Default: off.
pub fn allow_without_secretmem(allow: bool) {
    MLOCK_ALLOWED.store(allow, Ordering::SeqCst);
}

/// Runs `f` with `input` hardened.
///
/// # Errors
/// Without the allocator [`Error::AllocatorMissing`], otherwise [`Error::MemoryLock`].
pub fn run<I: Input, R: Returned>(limits: Limits, input: I, f: fn(I) -> R) -> Result<R> {
    let limits = limits.allow_mlock(MLOCK_ALLOWED.load(Ordering::SeqCst));
    secretrun::run(limits, input, f).map_err(|e| match e {
        secretrun::Error::AllocatorMissing => Error::AllocatorMissing,
        _ => Error::MemoryLock,
    })
}

/// Secret buffer with `len` default elements.
///
/// # Errors
/// [`Error::MemoryLock`].
pub fn zeroed<T: Copy + Default>(len: usize) -> Result<SecretWorkspace<T>> {
    let allow = MLOCK_ALLOWED.load(Ordering::SeqCst);
    Ok(SecretWorkspace::zeroed_allow_mlock(len, allow)?)
}

/// Secret copy of `source`; the caller remains responsible for the original.
///
/// # Errors
/// As [`zeroed`].
pub fn copy_of(source: &[u8]) -> Result<SecretBytes> {
    let mut copy = zeroed(source.len())?;
    copy.expose_mut().copy_from_slice(source);
    Ok(copy)
}

/// Result leaving the locked scope, pointer-free: 0 ok, 1 crypto, 2+ I/O kind.
pub type Outcome = Public<u8>;
/// Success.
pub const OK: Outcome = Public(0);
/// Failure of a cryptographic operation; the caller chooses the reported error.
pub const CRYPTO: Outcome = Public(1);
const KINDS: [ErrorKind; 10] = [
    ErrorKind::Other,
    // Locked region full (provider using `try_reserve`).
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
    Public(u8::try_from(index).map_or(2, |index| index + 2))
}

/// Runs `f` with `input` and [`FORMAT`] and decodes its outcome; `crypto` is the error for [`CRYPTO`].
///
/// # Errors
/// As [`run`] and [`outcome`].
pub fn protected<I: Input>(input: I, f: fn(I) -> Outcome, crypto: Error) -> Result<()> {
    outcome(run(FORMAT, input, f)?, crypto)
}

/// Decodes an [`Outcome`]; `crypto` is the error for [`CRYPTO`].
///
/// # Errors
/// `crypto` for [`CRYPTO`], otherwise [`Error::Io`].
pub fn outcome(code: Outcome, crypto: Error) -> Result<()> {
    match code {
        OK => Ok(()),
        CRYPTO => Err(crypto),
        Public(code) => Err(Error::Io(KINDS[usize::from(code - 2)])),
    }
}

#[cfg(test)]
#[path = "guarded_tests.rs"]
mod tests;
