//! DE: AES-256-GCM (authentifizierte Verschlüsselung) und Erzeugung von
//! AES-256-Schlüsseln. Nonce: 96 Bit, pro Verschlüsselung neu aus dem OS-CSPRNG.
//! Der Tag-Vergleich erfolgt in der Crate in konstanter Zeit.
//!
//! EN: AES-256-GCM (authenticated encryption) and generation of AES-256 keys.
//! Nonce: 96 bits, freshly drawn from the OS CSPRNG for every encryption.
//! The tag comparison is constant-time inside the crate.
//!
//! DE: Schlüsselaufbau, Ver- und Entschlüsseln laufen in `pqkeep_platform::hardened::run` (Geheimstack, gesperrter
//! Heap-Bereich, Registerlöschung; #386). Puffer und Zustand sind vorher gesperrt angelegt, innen läuft nur die Rechnung.
//! EN: Key schedule, encryption and decryption run in `pqkeep_platform::hardened::run` (secret stack, locked heap
//! region, register clearing; #386). Buffers and state are locked beforehand, only the computation runs inside.
//! DE: Andere Zielsysteme haben keinen Eintrittspunkt; dort läuft die Rechnung direkt (Stand vor #386).
//! EN: Other targets have no entry point; there the computation runs directly (state before #386).

use aes_gcm::aead::{AeadInOut, Nonce, consts};
#[cfg(any(target_os = "linux", windows))]
use pqkeep_platform::hardened::{self, HardenedError, Kind};
#[cfg(any(target_os = "linux", windows))]
use pqkeep_platform::secret_heap::{Plain, SecretHeapError};

use super::secret_state::SecretState;
use aes_gcm::ProtectedAes256Gcm as Aes256Gcm;

use crate::crypto::{SecretBytes, rng};
use crate::{Error, Result};

/// DE: Schlüssellänge (256 Bit). EN: Key length (256 bits).
pub const KEY_LEN: usize = 32;
/// DE: Nonce-Länge (96 Bit). EN: Nonce length (96 bits).
pub const NONCE_LEN: usize = 12;
/// DE: Länge des Authentifizierungs-Tags. EN: Authentication tag length.
pub const TAG_LEN: usize = 16;

/// DE: Ergebnis einer Verschlüsselung (beide Teile sind öffentlich).
/// EN: Result of an encryption (both parts are public).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// DE: Zufällige Nonce. EN: Random nonce.
    pub nonce: [u8; NONCE_LEN],
    /// DE: Chiffrat inklusive 16-Byte-Tag am Ende. EN: Ciphertext incl. trailing 16-byte tag.
    pub ciphertext: Vec<u8>,
}

/// DE: Erzeugt einen neuen AES-256-Schlüssel aus dem OS-CSPRNG.
/// EN: Generates a new AES-256 key from the OS CSPRNG.
///
/// # Errors
/// DE/EN: [`Error::Rng`].
pub fn generate_key() -> Result<SecretBytes> {
    rng::secret(KEY_LEN)
}

pub(crate) fn cipher(key: &[u8]) -> Result<SecretState<Aes256Gcm>> {
    let key: &[u8; KEY_LEN] = key
        .try_into()
        .map_err(|_| Error::InvalidInput { field: "key" })?;
    // DE: Vollständigen öffentlichen Anfangszustand vor privatem Key-Schedule sperren.
    // EN: Prelock complete public initial state before private key scheduling.
    let mut state = SecretState::new(Aes256Gcm::default())?;
    let gcm = state.get_mut();
    if !hardened_aead(|| gcm.initialize(key).is_ok())? {
        return Err(Error::Crypto);
    }
    Ok(state)
}

/// DE: Führt `f` gehärtet aus; ohne Allokator [`Error::AllocatorMissing`], sonst [`Error::MemoryLock`] (nie ungeschützt).
/// EN: Runs `f` hardened; without allocator [`Error::AllocatorMissing`], else [`Error::MemoryLock`] (never unprotected).
#[cfg(any(target_os = "linux", windows))]
pub(crate) fn hardened_aead<R: Plain>(f: impl FnOnce() -> R) -> Result<R> {
    hardened::run(Kind::Aead, f).map_err(|e| match e {
        HardenedError::Heap(SecretHeapError::NotInstalled) => Error::AllocatorMissing,
        _ => Error::MemoryLock,
    })
}

/// DE: Ohne Eintrittspunkt (andere Zielsysteme): direkt ausführen. EN: Without entry point (other targets): run directly.
#[cfg(not(any(target_os = "linux", windows)))]
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn hardened_aead<R: Copy + 'static>(f: impl FnOnce() -> R) -> Result<R> {
    Ok(f())
}

/// DE: Entschlüsselt `work` an Ort und Stelle gehärtet; falscher Tag ergibt [`Error::Decrypt`].
/// EN: Decrypts `work` in place, hardened; a wrong tag yields [`Error::Decrypt`].
pub(crate) fn decrypt_in_place(
    cipher: &Aes256Gcm,
    nonce: [u8; NONCE_LEN],
    aad: &[u8],
    work: &mut [u8],
    tag: [u8; TAG_LEN],
) -> Result<()> {
    let ok = hardened_aead(|| {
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

/// DE: Verschlüsselt `plaintext` und authentifiziert zusätzlich `aad`.
/// EN: Encrypts `plaintext` and additionally authenticates `aad`.
///
/// # Errors
/// DE/EN: [`Error::InvalidInput`] (Schlüssellänge / key length), [`Error::Rng`], [`Error::Crypto`].
pub fn seal(key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Sealed> {
    let cipher = cipher(key)?;
    let nonce = rng::array::<NONCE_LEN>()?;
    let ciphertext = seal_locked(cipher.get(), nonce, plaintext, aad)?;
    Ok(Sealed { nonce, ciphertext })
}

/// DE: Wie [`seal`], aber mit vorgegebener Nonce (Format v2: die Nonce steht im Header und ist
/// Teil der AAD, muss also vorher feststehen). Der Aufrufer muss die Nonce frisch und zufällig
/// wählen und darf sie je Schlüssel nur einmal verwenden.
/// EN: Like [`seal`] but with a given nonce (format v2: the nonce is part of the header and of
/// the AAD, so it must be fixed beforehand). The caller must pick a fresh random nonce and use
/// it only once per key.
pub(crate) fn seal_with_nonce(
    key: &[u8],
    nonce: [u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    seal_locked(cipher(key)?.get(), nonce, plaintext, aad)
}

// DE: Keine ungesperrte Klartextkopie im allokierenden AEAD-Komfortadapter.
// EN: Never pass plaintext through the allocating AEAD convenience adapter.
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
    let (ok, tag) = hardened_aead(|| {
        match cipher.encrypt_inout_detached(&Nonce::<C>::from(nonce), aad, buf.into()) {
            Ok(tag) => (true, <[u8; TAG_LEN]>::from(tag)),
            Err(_) => (false, [0; TAG_LEN]),
        }
    })?;
    if !ok {
        return Err(Error::Crypto);
    }
    // DE: Erst nach erfolgreicher Verschlüsselung in öffentlichen Speicher kopieren.
    // EN: Copy to public storage only after successful encryption.
    let mut ciphertext = Vec::new();
    ciphertext
        .try_reserve_exact(work.len().checked_add(TAG_LEN).ok_or(Error::Crypto)?)
        .map_err(|_| Error::Crypto)?;
    ciphertext.extend_from_slice(work.expose());
    ciphertext.extend_from_slice(&tag);
    Ok(ciphertext)
}

/// DE: Entschlüsselt und prüft den Tag. Jede Abweichung (Schlüssel, Nonce,
/// Chiffrat, Tag, AAD, Länge) führt zu [`Error::Decrypt`] ohne Klartext.
/// EN: Decrypts and verifies the tag. Any mismatch (key, nonce, ciphertext,
/// tag, AAD, length) results in [`Error::Decrypt`] without plaintext.
///
/// # Errors
/// DE/EN: [`Error::InvalidInput`], [`Error::Decrypt`].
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

#[cfg(all(test, not(feature = "secret-alloc"), any(target_os = "linux", windows)))]
#[path = "aead_allocator_tests.rs"]
mod allocator_tests;
#[cfg(test)]
#[path = "aead_locked_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "aead_workspace_tests.rs"]
mod workspace_tests;
