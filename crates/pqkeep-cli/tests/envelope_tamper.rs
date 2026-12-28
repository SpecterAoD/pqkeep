//! Tampering with valid-looking containers: each header field is changed so
//! that parsing still succeeds – unlocking must then fail.

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use pqkeep_cli::Error;
use pqkeep_cli::age::age_key;
use pqkeep_cli::crypto::KeyAlgorithm;
use pqkeep_cli::envelope::KeyFile;
use pqkeep_cli::security::StrongPassphrase;
use serde_json::{Value, json};
use sha3::{Digest, Sha3_256};

fn setup(alg: KeyAlgorithm) -> (Value, StrongPassphrase) {
    let (file, pass) = common::key_file(alg);
    (
        serde_json::from_str(&file.to_json().unwrap()).unwrap(),
        pass,
    )
}

fn unlock_err(v: &Value, pass: &StrongPassphrase) -> Option<Error> {
    let file = KeyFile::from_json(
        &serde_json::to_string(v).unwrap(),
        &pqkeep_cli::KEY_ALGORITHMS,
    )
    .expect("parsing must succeed");
    file.unlock(pass.as_ref()).err()
}

fn flip_b64(text: &str) -> String {
    use base64ct::{Base64, Encoding};
    let mut bytes = Base64::decode_vec(text).unwrap();
    bytes[0] ^= 1;
    Base64::encode_string(&bytes)
}

#[test]
fn metadata_and_time_are_authenticated() {
    let (base, pass) = setup(pqkeep_cli::AGE_HYBRID);
    let edits: [(&str, &str, Value); 6] = [
        ("metadata", "name", json!("Mallory")),
        ("metadata", "department", json!("Einkauf")),
        ("metadata", "company", json!("Neu GmbH")),
        ("metadata", "account_type", json!("admin")),
        ("metadata", "organization", Value::Null),
        ("created_utc", "", json!("2030-01-01T00:00:00Z")),
    ];
    for (outer, inner, value) in edits {
        let mut v = base.clone();
        if inner.is_empty() {
            v[outer] = value;
        } else if value.is_null() {
            v[outer].as_object_mut().unwrap().remove(inner);
        } else {
            v[outer][inner] = value;
        }
        assert_eq!(
            unlock_err(&v, &pass),
            Some(Error::Decrypt),
            "{outer}.{inner}"
        );
    }
}

#[test]
fn swapped_public_key_with_matching_key_id_detected() {
    // Attacker replaces the public key and adjusts the key ID.
    let (mut v, pass) = setup(pqkeep_cli::AGE_HYBRID);
    let (_, other) = age_key::generate().unwrap();
    v["public_key"] = json!(<base64ct::Base64 as base64ct::Encoding>::encode_string(
        &other
    ));
    v["key_id"] = json!(hex::encode(Sha3_256::digest(&other)));
    assert_eq!(unlock_err(&v, &pass), Some(Error::Decrypt));
}

#[test]
fn crypto_fields_are_authenticated() {
    let (base, pass) = setup(pqkeep_cli::PGP_HYBRID);
    for (outer, inner) in [
        ("kdf", "salt"),
        ("cipher", "nonce"),
        ("cipher", "ciphertext"),
    ] {
        let mut v = base.clone();
        v[outer][inner] = json!(flip_b64(v[outer][inner].as_str().unwrap()));
        assert_eq!(
            unlock_err(&v, &pass),
            Some(Error::Decrypt),
            "{outer}.{inner}"
        );
    }
    for (name, value) in [
        ("memory_kib", json!(65 * 1024)),
        ("iterations", json!(4)),
        ("parallelism", json!(2)),
    ] {
        let mut v = base.clone();
        assert_ne!(v["kdf"][name], value, "{name} must change");
        v["kdf"][name] = value;
        assert_eq!(unlock_err(&v, &pass), Some(Error::Decrypt), "{name}");
    }
}

#[test]
fn algorithm_swap_rejected() {
    // Other algorithm → wrong public key length when parsing.
    let (mut v, _pass) = setup(pqkeep_cli::AGE_HYBRID);
    v["algorithm"] = json!(pqkeep_cli::PGP_HYBRID.id());
    let err = KeyFile::from_json(
        &serde_json::to_string(&v).unwrap(),
        &pqkeep_cli::KEY_ALGORITHMS,
    )
    .err();
    assert_eq!(
        err,
        Some(Error::InvalidInput {
            field: "public_key"
        })
    );
}

#[test]
fn wrong_passphrase_fails() {
    let (v, _pass) = setup(pqkeep_cli::AGE_HYBRID);
    let other = common::random_passphrase();
    assert_eq!(unlock_err(&v, &other), Some(Error::Decrypt));
}
