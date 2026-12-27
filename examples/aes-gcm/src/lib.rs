//! AES-256-GCM from crates.io, unmodified, inside `secretrun::run`.
#![forbid(unsafe_code)]

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Tag};
use secretrun::{Error, Limits, Public, SecretAlloc, SecretBytes, run};

/// `run` needs this allocator; without it, it returns an error.
#[global_allocator]
static ALLOCATOR: SecretAlloc = SecretAlloc::system();

/// Stack and heap for one call, in KiB. `secretrun::measure` shows what a call needs.
const LIMITS: Limits = Limits::kib(64, 64);

/// Encrypts `message` in place and returns the tag, or `None` if the cipher refuses. A nonce must never repeat for a key.
pub fn seal(
    key: &SecretBytes,
    nonce: [u8; 12],
    message: &mut SecretBytes,
) -> Result<Option<[u8; 16]>, Error> {
    // Key schedule and hash state exist only in here. The closure cannot capture anything, so a copy of the key cannot slip in.
    let tag = run(
        LIMITS,
        (key, message, Public(nonce)),
        |(key, message, Public(nonce))| {
            let cipher = Aes256Gcm::new_from_slice(key.expose()).ok()?;
            let tag =
                cipher.encrypt_inout_detached(&nonce.into(), b"", message.expose_mut().into());
            tag.ok().map(|tag| Public(tag.into())) // leaves the call only if marked as public
        },
    )?;
    Ok(tag.map(|Public(tag)| tag))
}

/// Decrypts `message` in place; `false` if key, nonce, tag or message do not match.
pub fn open(
    key: &SecretBytes,
    nonce: [u8; 12],
    message: &mut SecretBytes,
    tag: [u8; 16],
) -> Result<bool, Error> {
    let input = (key, message, Public((nonce, tag)));
    run(LIMITS, input, |(key, message, Public((nonce, tag)))| {
        let Ok(cipher) = Aes256Gcm::new_from_slice(key.expose()) else {
            return false;
        };
        let tag = Tag::from(tag);
        cipher
            .decrypt_inout_detached(&nonce.into(), b"", message.expose_mut().into(), &tag)
            .is_ok()
    })
}
