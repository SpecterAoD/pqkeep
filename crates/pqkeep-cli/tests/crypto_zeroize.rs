//! Zeroize: secret types are `ZeroizeOnDrop` (type-level check) and
//! `zeroize()` really clears buffers. Limits: see `docs/MEMORY_HARDENING.md`.

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pqkeep_cli::crypto::{SecretBytes, aead, rng};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn secret_types_are_zeroize_on_drop() {
    assert_zeroize_on_drop::<SecretBytes>();
    assert_zeroize_on_drop::<Zeroizing<Vec<u8>>>();
    // Key types of the crypto crates used internally.
    assert_zeroize_on_drop::<ml_kem::DecapsulationKey<ml_kem::MlKem768>>();
    assert_zeroize_on_drop::<ml_dsa::SigningKey<ml_dsa::MlDsa65>>();
}

#[test]
fn zeroize_clears_slice() {
    let mut buf = [0xAAu8; 64];
    buf.zeroize();
    assert!(buf.iter().all(|&b| b == 0));
}

#[test]
fn secret_bytes_zeroize_empties_content() {
    let mut s = rng::secret(aead::KEY_LEN).unwrap();
    assert_eq!(s.len(), 32);
    s.zeroize();
    // `Vec::zeroize` zeroes the memory and sets the length to 0.
    assert!(s.is_empty());
    assert_eq!(s.expose(), &[] as &[u8]);
}

#[test]
fn secret_bytes_keeps_content_until_dropped() {
    // test-secret: pattern: content of a buffer, not used as a key
    let s = SecretBytes::from_slice(&[1, 2, 3]).unwrap();
    assert_eq!(s.expose(), &[1, 2, 3]);
    assert_eq!(s.len(), 3);
}
