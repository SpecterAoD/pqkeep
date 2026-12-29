//! FIPS 203, 7.2: an ML-KEM key with a coefficient that is not reduced modulo q is refused, even in a certificate with
//! valid signatures (#638).
#![allow(clippy::unwrap_used)]

#[path = "../../secretrun/tests/common/allocator.rs"]
mod allocator;
#[allow(dead_code)] // shared with `tests/pgp_validity.rs`, which uses the rest
mod pgp_fixture;

use std::fs;
use std::path::Path;

use pgp::composed::{SignedPublicKey, SignedPublicSubKey, SignedSecretKey};
use pgp::packet::{KeyFlags, PublicSubkey, SignatureType, SubpacketData};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, KeyVersion, Password, PublicParams};
use pqkeep_openpgp::pgp_encrypt_file;
use tempfile::tempdir;

/// Modulus of ML-KEM.
const Q: u16 = 3329;
/// The X25519 key comes first.
const ML_KEM: usize = 32;

/// Certificate with correct signatures whose ML-KEM key starts with the coefficient `first`.
fn certificate(key: &SignedSecretKey, first: u16) -> SignedPublicKey {
    let mut public = key.to_public_key();
    let original = &public.public_subkeys[1].key;
    let mut data = original.public_params().to_bytes().unwrap();
    let [low, high] = first.to_le_bytes();
    data[ML_KEM] = low;
    data[ML_KEM + 1] = (data[ML_KEM + 1] & 0xf0) | high;
    // rPGP writes the bytes unchanged, but cannot build such a key itself.
    let params = PublicParams::Unknown { data: data.into() };
    let (algorithm, created) = (original.algorithm(), original.created_at());
    let subkey = PublicSubkey::new(KeyVersion::V6, algorithm, created, None, params).unwrap();
    let mut flags = KeyFlags::default();
    flags.set_encrypt_storage(true);
    let primary = &key.primary_key;
    let flags = vec![SubpacketData::KeyFlags(flags)];
    let binding = pgp_fixture::config(
        primary,
        SignatureType::SubkeyBinding,
        pgp_fixture::ago(1),
        flags,
    )
    .sign_subkey_binding(primary, primary.public_key(), &Password::empty(), &subkey)
    .unwrap();
    public.public_subkeys[1] = SignedPublicSubKey::new(subkey, vec![binding]);
    public.verify_bindings().unwrap();
    public
}

fn encrypts(dir: &Path, certificate: &SignedPublicKey) -> bool {
    let path = |name: &str| dir.join(name);
    fs::write(path("certificate"), certificate.to_bytes().unwrap()).unwrap();
    fs::write(path("source"), b"data").unwrap();
    let result = pgp_encrypt_file(&path("source"), &path("out"), &[&path("certificate")]);
    assert_eq!(result.is_ok(), path("out").exists());
    result.is_ok()
}

#[test]
fn an_ml_kem_key_that_is_not_reduced_is_refused() {
    let key = pgp_fixture::key();
    for (first, accepted) in [(Q - 1, true), (Q, false), (0xfff, false)] {
        let dir = tempdir().unwrap();
        let certificate = certificate(&key, first);
        assert_eq!(encrypts(dir.path(), &certificate), accepted, "{first}");
    }
}
