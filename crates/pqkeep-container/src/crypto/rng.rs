//! Randomness exclusively from the operating system (CSPRNG via `getrandom`).
//! No custom generators, no `thread_rng`.

use crate::crypto::{SecretBytes, guarded};
use crate::{Error, Result};

/// Fills the buffer with random bytes from the operating system.
///
/// # Errors
/// [`Error::Rng`] if the operating system cannot provide randomness.
pub fn fill(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| Error::Rng)
}

/// Returns an array of `N` random bytes (for public values such as salt/nonce).
///
/// # Errors
/// [`Error::Rng`].
pub fn array<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}

/// Returns `len` secret random bytes (for seeds and keys).
///
/// # Errors
/// [`Error::Rng`].
pub fn secret(len: usize) -> Result<SecretBytes> {
    let mut out = guarded::zeroed(len)?;
    fill(out.expose_mut())?;
    Ok(out)
}
