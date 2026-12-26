//! AES-256-GCM (authenticated encryption) and generation of AES-256 keys.
//! Nonce: 96 bits, freshly drawn from the OS CSPRNG for every encryption.
//! The tag comparison is constant-time inside the crate.
//!
//! The unmodified crate runs completely in `secretrun::run` (secret stack, locked heap region, register clearing;
//! #386): the cipher with its key schedule is created and dropped there. Key and buffers are locked beforehand.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{AeadInOut, KeyInit};
use secretrun::Public;

use crate::crypto::{SecretBytes, guarded, rng};
use crate::{Error, Result};

/// Key length (256 bits).
pub const KEY_LEN: usize = 32;
/// Nonce length (96 bits).
pub const NONCE_LEN: usize = 12;
/// Authentication tag length.
pub const TAG_LEN: usize = 16;

/// Result of an encryption (both parts are public).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// Random nonce.
    pub nonce: [u8; NONCE_LEN],
    /// Ciphertext incl. trailing 16-byte tag.
    pub ciphertext: Vec<u8>,
}

fn key_array(key: &[u8]) -> Result<&[u8; KEY_LEN]> {
    key.try_into()
        .map_err(|_| Error::InvalidInput { field: "key" })
}

/// Encrypts `plaintext` and additionally authenticates `aad`.
///
/// # Errors
/// [`Error::InvalidInput`] (key length), [`Error::Rng`], [`Error::Crypto`].
pub fn seal(key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Sealed> {
    let key = key_array(key)?;
    let nonce = rng::array::<NONCE_LEN>()?;
    let ciphertext = seal_with_nonce(key, nonce, plaintext, aad)?;
    Ok(Sealed { nonce, ciphertext })
}

fn seal_with_nonce(
    key: &[u8; KEY_LEN],
    nonce: [u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    seal_in_run(plaintext, |buf| {
        Aes256Gcm::new(key.into())
            .encrypt_inout_detached(&nonce.into(), aad, buf.into())
            .ok()
            .map(Into::into)
    })
}

/// Runs `encrypt` in `run` on a locked copy of `plaintext`. It encrypts in place and returns the tag; the
/// allocating convenience functions of the crate would put plaintext into ordinary memory.
fn seal_in_run(
    plaintext: &[u8],
    encrypt: impl FnOnce(&mut [u8]) -> Option<[u8; TAG_LEN]>,
) -> Result<Vec<u8>> {
    let mut work = SecretBytes::from_slice(plaintext)?;
    let buf = work.expose_mut();
    let (ok, Public(tag)) = guarded::run(guarded::AEAD, || match encrypt(buf) {
        Some(tag) => (true, Public(tag)),
        None => (false, Public([0; TAG_LEN])),
    })?;
    if !ok {
        return Err(Error::Crypto);
    }
    // Copy to public storage only after successful encryption.
    let mut ciphertext = Vec::new();
    ciphertext
        .try_reserve_exact(work.len().checked_add(TAG_LEN).ok_or(Error::Crypto)?)
        .map_err(|_| Error::Crypto)?;
    ciphertext.extend_from_slice(work.expose());
    ciphertext.extend_from_slice(&tag);
    Ok(ciphertext)
}

/// Decrypts and verifies the tag. Any mismatch (key, nonce, ciphertext,
/// tag, AAD, length) results in [`Error::Decrypt`] without plaintext.
///
/// # Errors
/// [`Error::InvalidInput`], [`Error::Decrypt`].
pub fn open(key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<SecretBytes> {
    let key = key_array(key)?;
    let nonce = <[u8; NONCE_LEN]>::try_from(nonce).map_err(|_| Error::Decrypt)?;
    if ciphertext.len() < TAG_LEN {
        return Err(Error::Decrypt);
    }
    let n = ciphertext.len() - TAG_LEN;
    let mut plaintext = SecretBytes::from_slice(&ciphertext[..n])?;
    let tag = <[u8; TAG_LEN]>::try_from(&ciphertext[n..]).map_err(|_| Error::Decrypt)?;
    let buf = plaintext.expose_mut();
    let ok = guarded::run(guarded::AEAD, || {
        Aes256Gcm::new(key.into())
            .decrypt_inout_detached(&nonce.into(), aad, buf.into(), &tag.into())
            .is_ok()
    })?;
    if ok {
        Ok(plaintext)
    } else {
        Err(Error::Decrypt)
    }
}

#[cfg(test)]
#[path = "aead_locked_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "aead_vector_tests.rs"]
mod vector_tests;
