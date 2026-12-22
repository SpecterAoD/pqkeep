//! AES-256-GCM. Key and plaintext are generated inside the call and wiped by us, so whatever is found afterwards was
//! left by the provider (the `null` variant checks that assumption).

use crate::byte;
use aes_gcm::aead::AeadInOut;
use std::hint::black_box;
use zeroize::Zeroize;

pub const KEY: (u8, u8) = (0xC3, 11);
pub const PLAIN: (u8, u8) = (0x2E, 9);
const NONCE: [u8; 12] = [7; 12];

#[cfg(not(feature = "patched"))]
fn cipher(key: &[u8; 32]) -> aes_gcm::Aes256Gcm {
    use aes_gcm::KeyInit;
    aes_gcm::Aes256Gcm::new(key.into())
}

#[cfg(feature = "patched")]
fn cipher(key: &[u8; 32]) -> aes_gcm::ProtectedAes256Gcm {
    let mut cipher = aes_gcm::ProtectedAes256Gcm::default();
    cipher.initialize(key).unwrap();
    cipher
}

fn key() -> [u8; 32] {
    let mut key = [0u8; 32];
    fill(&mut key, KEY);
    key
}

pub fn fill(out: &mut [u8], (base, step): (u8, u8)) {
    let (base, step) = black_box((base, step));
    for (i, b) in out.iter_mut().enumerate() {
        // Volatile: no vectorised copy of the pattern in between.
        unsafe { core::ptr::write_volatile(b, byte(base, step, i)) };
    }
}

fn is_plain(buf: &[u8]) -> bool {
    buf.iter()
        .enumerate()
        .all(|(i, b)| *b == byte(PLAIN.0, PLAIN.1, i))
}

/// Harness only, no provider.
#[inline(never)]
pub fn null(len: usize) -> bool {
    let mut key = key();
    let mut buf = vec![0u8; len];
    fill(&mut buf, PLAIN);
    black_box((&mut key, &mut buf));
    let ok = is_plain(&buf);
    key.zeroize();
    buf.zeroize();
    ok
}

/// Seal and open; true if the plaintext came back.
#[inline(never)]
pub fn success(len: usize) -> bool {
    let mut key = key();
    let mut buf = vec![0u8; len];
    fill(&mut buf, PLAIN);
    let ok = {
        let cipher = cipher(&key);
        let tag = cipher
            .encrypt_inout_detached(&NONCE.into(), b"aad", buf.as_mut_slice().into())
            .unwrap();
        black_box(&mut buf);
        cipher
            .decrypt_inout_detached(&NONCE.into(), b"aad", buf.as_mut_slice().into(), &tag)
            .is_ok()
    };
    let ok = ok && is_plain(&buf);
    key.zeroize();
    buf.zeroize();
    ok
}

/// Open a ciphertext made by another program, with one tag bit flipped; true if it was refused.
#[inline(never)]
pub fn wrong_tag(sealed: &[u8]) -> bool {
    let mut key = key();
    let (data, tag) = sealed.split_at(sealed.len() - 16);
    let mut buf = data.to_vec();
    let mut tag: [u8; 16] = tag.try_into().unwrap();
    let genuine = {
        let cipher = cipher(&key);
        tag[0] ^= 1;
        let refused = cipher
            .decrypt_inout_detached(
                &NONCE.into(),
                b"aad",
                buf.as_mut_slice().into(),
                &tag.into(),
            )
            .is_err();
        refused && buf == data
    };
    key.zeroize();
    buf.zeroize();
    genuine
}

/// Seal or open in a caller-owned buffer, as PQKeep does (for timing).
#[inline(never)]
pub fn seal_in(buf: &mut [u8]) -> bool {
    let mut key = key();
    let ok = cipher(&key)
        .encrypt_inout_detached(&NONCE.into(), b"aad", buf.into())
        .is_ok();
    key.zeroize();
    ok
}
