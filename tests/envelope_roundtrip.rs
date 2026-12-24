//! DE: Roundtrip aller Algorithmen: erzeugen → JSON → einlesen → entsperren →
//! Schlüssel funktioniert. EN: Round trip for all algorithms: generate → JSON →
//! parse → unlock → key works.

// DE: Tests dürfen unwrap/expect nutzen (auch in Hilfsfunktionen); Produktionscode nicht.
// EN: Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use pqkeep::Error;
use pqkeep::age::age_key;
use pqkeep::crypto::kdf::KdfParams;
use pqkeep::envelope::{self, KeyFile, Metadata};
use pqkeep::passphrase::UncheckedPassphrase;

fn named(name: &str) -> Metadata {
    Metadata {
        name: name.to_owned(),
        ..Metadata::default()
    }
}

fn check_key_works(unlocked: &envelope::UnlockedKey) {
    let secret = unlocked.secret().expose();
    let public = if unlocked.algorithm == pqkeep::PGP_HYBRID {
        pqkeep::openpgp::pgp_key::public_from_secret(secret).unwrap()
    } else {
        assert_eq!(unlocked.algorithm, pqkeep::AGE_HYBRID);
        age_key::public_from_seed(secret).unwrap()
    };
    assert_eq!(public, unlocked.public_key);
}

#[test]
fn all_algorithms_roundtrip() {
    for alg in pqkeep::KEY_ALGORITHMS {
        let (file, pass) = common::key_file(alg);
        let json = file.to_json().unwrap();
        let parsed = KeyFile::from_json(&json, &pqkeep::KEY_ALGORITHMS).unwrap();
        assert_eq!(parsed, file, "{alg:?}");
        assert_eq!(parsed.to_json().unwrap(), json, "stabil / stable");
        let unlocked = parsed.unlock(pass.as_ref()).unwrap();
        assert_eq!(unlocked.algorithm, alg);
        assert_eq!(unlocked.secret().len(), alg.secret_len());
        assert_eq!(unlocked.public_key.len(), alg.public_key_len());
        check_key_works(&unlocked);
    }
}

/// New keys use one lane; a key file with more lanes must stay usable, also after `rekey`.
#[test]
fn key_file_with_more_lanes_opens_and_rekeys() {
    let pass = common::random_passphrase();
    let new_pass = common::random_passphrase();
    let params = KdfParams {
        parallelism: 4,
        ..common::min_params()
    };
    let meta = Metadata {
        name: "Test User".to_owned(),
        ..Metadata::default()
    };
    let file = KeyFile::generate(&pass, pqkeep::AGE_HYBRID, &meta, &params).unwrap();
    let parsed = KeyFile::from_json(&file.to_json().unwrap(), &pqkeep::KEY_ALGORITHMS).unwrap();
    assert_eq!(parsed.kdf_params(), params);
    check_key_works(&parsed.unlock(pass.as_ref()).unwrap());
    let rekeyed = parsed.rekey(pass.as_ref(), &new_pass, None).unwrap();
    assert_eq!(rekeyed.kdf_params(), params);
    check_key_works(&rekeyed.unlock(new_pass.as_ref()).unwrap());
}

/// The container leaves the strength to the caller, but only through a type that says so.
#[test]
fn visibly_unchecked_passphrase_protects_and_opens() {
    let weak = common::passphrase("weak");
    let file = KeyFile::generate(
        &UncheckedPassphrase(&weak),
        pqkeep::AGE_HYBRID,
        &Metadata {
            name: "Test User".to_owned(),
            ..Metadata::default()
        },
        &common::min_params(),
    )
    .unwrap();
    check_key_works(&file.unlock(&weak).unwrap());
    let other = common::passphrase("other");
    assert_eq!(file.unlock(&other).err(), Some(Error::Decrypt));
}

#[test]
fn json_contains_expected_fields_and_no_secret() {
    let (file, _pass) = common::key_file(pqkeep::AGE_HYBRID);
    let json = file.to_json().unwrap();
    for key in [
        "\"magic\": \"PQKEEP-KEY\"",
        "\"format_version\": 1",
        "\"algorithm\": \"AGE-MLKEM768X25519\"",
        "\"argon2id\"",
        "\"aes-256-gcm\"",
        "\"name\": \"Test User\"",
    ] {
        assert!(json.contains(key), "{key}");
    }
    assert!(
        !json.contains("\"company\""),
        "leere Felder fehlen / empty fields omitted"
    );
    assert_eq!(file.key_id_hex().len(), 64);
}

#[test]
fn key_id_is_sha3_of_public_key() {
    use sha3::{Digest, Sha3_256};
    for alg in pqkeep::KEY_ALGORITHMS {
        let (file, _) = common::key_file(alg);
        let expected = hex::encode(Sha3_256::digest(file.public_key()));
        assert_eq!(file.key_id_hex(), expected, "{alg:?}");
    }
}

#[test]
fn metadata_is_nfc_normalised_on_create() {
    let pass = common::random_passphrase();
    let meta = named("Jose\u{301}");
    let alg = pqkeep::AGE_HYBRID;
    let file = KeyFile::generate(&pass, alg, &meta, &common::min_params()).unwrap();
    assert_eq!(file.metadata().name, "Jos\u{e9}");
}

#[test]
fn create_rejects_mismatched_public_key() {
    let pass = common::random_passphrase();
    let (seed, _) = age_key::generate().unwrap();
    let (_, other) = age_key::generate().unwrap();
    let alg = pqkeep::AGE_HYBRID;
    let meta = named("x");
    let err = KeyFile::create(
        &pass,
        alg,
        seed.expose(),
        &other,
        &meta,
        &common::min_params(),
    );
    assert_eq!(
        err.err(),
        Some(Error::InvalidInput {
            field: "public_key"
        })
    );
}

#[test]
fn created_timestamp_is_rfc3339_now() {
    let (file, _) = common::key_file(pqkeep::AGE_HYBRID);
    let created = envelope::time::parse_rfc3339(file.created_utc()).unwrap();
    let now = envelope::time::parse_rfc3339(&envelope::time::now_rfc3339()).unwrap();
    assert!((now - created).abs() < 120);
}
