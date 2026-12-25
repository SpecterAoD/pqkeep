//! Single primitives through their general APIs. Secrets are filled in place and wiped by us.

use crate::{fill, inverted_eq};
use base64ct::{Base64, Encoding};
use ed25519_dalek::Signer;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use ml_dsa::MlDsa65;
use sha2::Sha256;
use std::hint::black_box;
use zeroize::Zeroize;

type Pattern = (u8, u8);
const IKM: Pattern = (0x4D, 19);
const X25519: Pattern = (0x95, 21);
const ED25519: Pattern = (0x63, 15);
const ML_DSA: Pattern = (0x1D, 27);
const TEXT: Pattern = (0x71, 37);
const MESSAGE: &[u8] = b"public message";

fn with_secret(pattern: Pattern, f: impl FnOnce(&[u8; 32]) -> bool) -> bool {
    let mut secret = [0u8; 32];
    fill(&mut secret, pattern);
    let ok = f(black_box(&secret));
    secret.zeroize();
    ok
}

/// Harness only, no provider.
#[inline(never)]
pub fn hkdf_null(_: &[u8]) -> bool {
    with_secret(IKM, |s| s[0] == IKM.0)
}
#[inline(never)]
pub fn x25519_null(_: &[u8]) -> bool {
    with_secret(X25519, |s| s[0] == X25519.0)
}
#[inline(never)]
pub fn ed25519_null(_: &[u8]) -> bool {
    with_secret(ED25519, |s| s[0] == ED25519.0)
}
#[inline(never)]
pub fn ml_dsa_null(_: &[u8]) -> bool {
    with_secret(ML_DSA, |s| s[0] == ML_DSA.0)
}
#[inline(never)]
pub fn codec_null(_: &[u8]) -> bool {
    with_secret(TEXT, |s| s[0] == TEXT.0)
}

/// Derives a MAC key and checks a MAC with it, as in an age header.
fn derive_and_verify(external: &[u8], flip: u8) -> bool {
    let (expected, mac) = external.split_at(32);
    let mut mac: [u8; 32] = mac.try_into().unwrap();
    mac[31] ^= flip;
    with_secret(IKM, |ikm| {
        let mut key = [0u8; 32];
        Hkdf::<Sha256>::new(Some(b"public salt"), ikm)
            .expand(b"public info", &mut key)
            .unwrap();
        let mut hmac = Hmac::<Sha256>::new_from_slice(&key).unwrap();
        hmac.update(MESSAGE);
        let verified = hmac.verify_slice(&mac).is_ok();
        let same = inverted_eq(&key, expected);
        key.zeroize();
        same && verified == (flip == 0)
    })
}

#[inline(never)]
pub fn hkdf(external: &[u8]) -> bool {
    derive_and_verify(external, 0)
}

#[inline(never)]
pub fn wrong_mac(external: &[u8]) -> bool {
    derive_and_verify(external, 1)
}

#[inline(never)]
pub fn x25519(external: &[u8]) -> bool {
    let (peer, shared) = external.split_at(32);
    let peer = x25519_dalek::PublicKey::from(<[u8; 32]>::try_from(peer).unwrap());
    with_secret(X25519, |secret| {
        let secret = x25519_dalek::StaticSecret::from(*secret);
        inverted_eq(secret.diffie_hellman(&peer).as_bytes(), shared)
    })
}

#[inline(never)]
pub fn ed25519(external: &[u8]) -> bool {
    with_secret(ED25519, |seed| {
        let key = ed25519_dalek::SigningKey::from_bytes(seed);
        key.sign(MESSAGE).to_bytes() == external
    })
}

fn ml_dsa_sign(check: impl FnOnce(&[u8]) -> bool) -> bool {
    with_secret(ML_DSA, |seed| {
        let key = ml_dsa::SigningKey::<MlDsa65>::from_seed(seed.into());
        let signature = key.expanded_key().sign_deterministic(MESSAGE, b"");
        check(&signature.unwrap().encode())
    })
}

pub fn ml_dsa_signature() -> Vec<u8> {
    let mut out = Vec::new();
    ml_dsa_sign(|signature| {
        out.extend_from_slice(signature);
        true
    });
    out
}

/// The output must be the very signature the search patterns were computed from.
#[inline(never)]
pub fn ml_dsa(external: &[u8]) -> bool {
    ml_dsa_sign(|signature| signature == external)
}

/// Public bytes around the secret, so that the strings are too large to be overwritten right after they are freed.
const FILLER: usize = 480;

fn with_document(f: impl FnOnce(&[u8]) -> bool) -> bool {
    let mut document = vec![b'p'; 2 * FILLER + 32];
    fill(&mut document[FILLER..FILLER + 32], TEXT);
    let ok = f(black_box(&document));
    document.zeroize();
    ok
}

/// Stricter than PQKeep's use: there, both crates only see public or encrypted data.
#[inline(never)]
pub fn encode(external: &[u8]) -> bool {
    with_document(|document| {
        let value = serde_json::json!({ "secret": Base64::encode_string(document) });
        inverted_eq(
            serde_json::to_string_pretty(&value).unwrap().as_bytes(),
            external,
        )
    })
}

fn parse(external: &[u8]) -> Option<Vec<u8>> {
    let mut text: Vec<u8> = external.iter().map(|b| !b).collect();
    let value = serde_json::from_slice::<serde_json::Value>(black_box(&text));
    text.zeroize();
    Base64::decode_vec(value.ok()?["secret"].as_str()?).ok()
}

/// Input and result belong to the caller and are wiped here; what remains comes from the crates.
#[inline(never)]
pub fn decode(external: &[u8]) -> bool {
    let mut bytes = parse(external).unwrap();
    let ok = with_document(|document| bytes == document);
    bytes.zeroize();
    ok
}

/// The closing brace is missing: refused after the secret was parsed.
#[inline(never)]
pub fn decode_damaged(external: &[u8]) -> bool {
    parse(&external[..external.len() - 1]).is_none()
}
