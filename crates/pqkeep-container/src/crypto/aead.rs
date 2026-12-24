//! AES-256-GCM (authenticated encryption) and generation of AES-256 keys.
//! Nonce: 96 bits, freshly drawn from the OS CSPRNG for every encryption.
//! The tag comparison is constant-time inside the crate.
//!
//! Key schedule, encryption and decryption run in `secretrun::hardened::run` (secret stack, locked heap
//! region, register clearing; #386). Buffers and state are locked beforehand, only the computation runs inside.

use aes_gcm::ProtectedAes256Gcm as Aes256Gcm;
use aes_gcm::aead::{AeadInOut, Nonce, consts};
use secretrun::SecretState;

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

pub(crate) fn cipher(key: &[u8]) -> Result<SecretState<Aes256Gcm>> {
    let key: &[u8; KEY_LEN] = key
        .try_into()
        .map_err(|_| Error::InvalidInput { field: "key" })?;
    // Prelock complete public initial state before private key scheduling.
    let mut state = SecretState::new(Aes256Gcm::default())?;
    let gcm = state.get_mut();
    if !guarded::run(guarded::AEAD, || gcm.initialize(key).is_ok())? {
        return Err(Error::Crypto);
    }
    Ok(state)
}

/// Decrypts `work` in place, hardened; a wrong tag yields [`Error::Decrypt`].
pub(crate) fn decrypt_in_place(
    cipher: &Aes256Gcm,
    nonce: [u8; NONCE_LEN],
    aad: &[u8],
    work: &mut [u8],
    tag: [u8; TAG_LEN],
) -> Result<()> {
    let ok = guarded::run(guarded::AEAD, || {
        cipher
            .decrypt_inout_detached(
                &Nonce::<Aes256Gcm>::from(nonce),
                aad,
                work.into(),
                &tag.into(),
            )
            .is_ok()
    })?;
    if ok { Ok(()) } else { Err(Error::Decrypt) }
}

/// Encrypts `plaintext` and additionally authenticates `aad`.
///
/// # Errors
/// [`Error::InvalidInput`] (key length), [`Error::Rng`], [`Error::Crypto`].
pub fn seal(key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Sealed> {
    let cipher = cipher(key)?;
    let nonce = rng::array::<NONCE_LEN>()?;
    let ciphertext = seal_locked(cipher.get(), nonce, plaintext, aad)?;
    Ok(Sealed { nonce, ciphertext })
}

// Never pass plaintext through the allocating AEAD convenience adapter.
pub(crate) fn seal_locked<C>(
    cipher: &C,
    nonce: [u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>>
where
    C: AeadInOut<NonceSize = consts::U12, TagSize = consts::U16>,
{
    let mut work = SecretBytes::from_slice(plaintext)?;
    let buf = work.expose_mut();
    let (ok, tag) = guarded::run(guarded::AEAD, || {
        match cipher.encrypt_inout_detached(&Nonce::<C>::from(nonce), aad, buf.into()) {
            Ok(tag) => (true, <[u8; TAG_LEN]>::from(tag)),
            Err(_) => (false, [0; TAG_LEN]),
        }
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
    let cipher = cipher(key)?;
    let nonce = <[u8; NONCE_LEN]>::try_from(nonce).map_err(|_| Error::Decrypt)?;
    if ciphertext.len() < TAG_LEN {
        return Err(Error::Decrypt);
    }
    let n = ciphertext.len() - TAG_LEN;
    let mut plaintext = SecretBytes::from_slice(&ciphertext[..n])?;
    let tag = <[u8; TAG_LEN]>::try_from(&ciphertext[n..]).map_err(|_| Error::Decrypt)?;
    decrypt_in_place(cipher.get(), nonce, aad, plaintext.expose_mut(), tag)?;
    Ok(plaintext)
}

#[cfg(test)]
#[path = "aead_locked_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "aead_workspace_tests.rs"]
mod workspace_tests;
