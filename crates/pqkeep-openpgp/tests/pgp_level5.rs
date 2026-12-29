//! `OpenPGP` keys of NIST level 5 (#501): the same guarantees as with level 3, both levels in one message, and the
//! sample data of RFC 9980, A.4.
#![allow(clippy::unwrap_used)]

#[path = "../../secretrun/tests/common/allocator.rs"]
mod allocator;
#[allow(dead_code)] // shared with `tests/pgp_validity.rs`, which uses the rest
mod pgp_fixture;

use std::fs;
use std::path::{Path, PathBuf};

use pgp::composed::{ArmorOptions, DetachedSignature, KeyType, SignedPublicKey, SignedSecretKey};
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::packet::{RevocationCode, SignatureType};
use pgp::types::{KeyDetails, Password};
use pqkeep_container::Error;
use pqkeep_container::crypto::{KeyAlgorithm, SecretBytes};
use pqkeep_container::envelope::{KeyFile, Metadata, UnlockedKey};
use pqkeep_container::passphrase::NewPassphrase;
use pqkeep_container::test_support::fixture::{min_params, new_passphrase};
use pqkeep_openpgp::{
    PGP_HYBRID, PGP_HYBRID_LEVEL5, dearmor, load_certificate, pgp_decrypt_file,
    pgp_decrypt_verify_file, pgp_encrypt_file, pgp_encrypt_sign_file, pgp_sign_file,
    pgp_verify_file, pgp_verify_file_strict,
};
use tempfile::tempdir;

struct Key {
    unlocked: UnlockedKey,
    created: u32,
    certificate: PathBuf,
}

/// Key from a key file and its exported certificate; `material` instead of random bytes.
fn key(dir: &Path, name: &str, algorithm: KeyAlgorithm, material: Option<(&[u8], u32)>) -> Key {
    let pass = new_passphrase();
    let meta = Metadata {
        name: name.into(),
        ..Metadata::default()
    };
    let params = min_params();
    let file = match material {
        None => KeyFile::generate(&pass, algorithm, &meta, &params),
        Some((bytes, _)) => {
            let secret = SecretBytes::from_slice(bytes).unwrap();
            let public = algorithm.public_from_secret(&secret).unwrap();
            KeyFile::create(&pass, algorithm, &secret, &public, &meta, &params)
        }
    }
    .unwrap();
    let json = file.to_json().unwrap();
    let file = KeyFile::from_json(&json, &[PGP_HYBRID, PGP_HYBRID_LEVEL5]).unwrap();
    assert_eq!(file.algorithm(), algorithm);
    let created = material.map_or_else(
        || pqkeep_openpgp::created_secs(file.created_utc()).unwrap(),
        |(_, created)| created,
    );
    let unlocked = file.unlock(pass.passphrase()).unwrap();
    let certificate = dir.join(name);
    pqkeep_openpgp::pgp_export(&unlocked, created, name, 730, &certificate).unwrap();
    Key {
        unlocked,
        created,
        certificate,
    }
}

impl Key {
    fn decrypt(&self, message: &Path, out: &Path) -> pqkeep_container::Result<Vec<u8>> {
        let result = pgp_decrypt_file(message, out, &self.unlocked, self.created);
        assert_eq!(result.is_ok(), out.exists());
        result.map(|_| {
            let data = fs::read(out).unwrap();
            fs::remove_file(out).unwrap();
            data
        })
    }
}

#[test]
fn the_certificate_holds_only_level5_algorithms() {
    let dir = tempdir().unwrap();
    let own = key(dir.path(), "own", PGP_HYBRID_LEVEL5, None);
    let certificate = load_certificate(&own.certificate).unwrap();
    assert_eq!(
        certificate.algorithm(),
        PublicKeyAlgorithm::MlDsa87Ed448,
        "primary key"
    );
    let subkeys: Vec<_> = certificate
        .public_subkeys
        .iter()
        .map(|sub| sub.key.algorithm())
        .collect();
    assert_eq!(subkeys, [PublicKeyAlgorithm::MlKem1024X448]);
}

/// One message for a level 3 and a level 5 key, signed by either.
#[test]
fn both_levels_read_and_verify_the_same_message() {
    let dir = tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    let level5 = key(dir.path(), "level5", PGP_HYBRID_LEVEL5, None);
    let level3 = key(dir.path(), "level3", PGP_HYBRID, None);
    let other = key(dir.path(), "other", PGP_HYBRID_LEVEL5, None);
    let recipients = [level3.certificate.as_path(), level5.certificate.as_path()];
    let (source, message, out) = (path("source"), path("message"), path("out"));
    for size in [0usize, 1, 65_536, 200_000] {
        let data = vec![0x5a; size];
        fs::write(&source, &data).unwrap();
        for signer in [None, Some(&level3), Some(&level5)] {
            match signer {
                None => pgp_encrypt_file(&source, &message, &recipients),
                Some(key) => {
                    let (unlocked, created) = (&key.unlocked, key.created);
                    pgp_encrypt_sign_file(&source, &message, &recipients, unlocked, created)
                }
            }
            .unwrap();
            for reader in [&level3, &level5] {
                assert_eq!(reader.decrypt(&message, &out), Ok(data.clone()));
                let verify = |certificate: &Path| {
                    let (key, created) = (&reader.unlocked, reader.created);
                    pgp_decrypt_verify_file(&message, &out, key, created, certificate)
                };
                let refused = signer.map_or(
                    Error::InvalidInput {
                        field: "signature_missing",
                    },
                    |_| Error::InvalidSignature,
                );
                assert_eq!(verify(&other.certificate), Err(refused));
                assert!(!out.exists());
                if let Some(signer) = signer {
                    verify(&signer.certificate).unwrap();
                    assert!(fs::read(&out).unwrap() == data);
                    fs::remove_file(&out).unwrap();
                }
            }
            assert_eq!(other.decrypt(&message, &out), Err(Error::Decrypt));
            let mut changed = fs::read(&message).unwrap();
            *changed.last_mut().unwrap() ^= 1;
            fs::write(&message, changed).unwrap();
            assert_eq!(level5.decrypt(&message, &out), Err(Error::Decrypt));
            fs::remove_file(&message).unwrap();
        }
    }
}

#[test]
fn detached_signatures_verify_and_tampering_is_detected() {
    let dir = tempdir().unwrap();
    let own = key(dir.path(), "own", PGP_HYBRID_LEVEL5, None);
    let other = key(dir.path(), "other", PGP_HYBRID_LEVEL5, None);
    let (data, signature) = (dir.path().join("data"), dir.path().join("signature"));
    fs::write(&data, b"agreed").unwrap();
    pgp_sign_file(&data, &signature, &own.unlocked, own.created).unwrap();
    let verify = |key: &Key| pgp_verify_file(&data, &signature, &key.certificate);
    let fingerprint = pqkeep_openpgp::pgp_key::fingerprint(&own.unlocked.public_key, own.created);
    assert_eq!(verify(&own), fingerprint);
    assert_eq!(verify(&other), Err(Error::InvalidSignature));
    fs::write(&data, b"changed").unwrap();
    assert_eq!(verify(&own), Err(Error::InvalidSignature));
}

/// The largest signature that `PQKeep` writes still passes its own size limits.
#[test]
fn a_signature_that_names_64_recipients_still_verifies() {
    let dir = tempdir().unwrap();
    let own = key(dir.path(), "own", PGP_HYBRID_LEVEL5, None);
    let path = |name: &str| dir.path().join(name);
    fs::write(path("source"), b"text").unwrap();
    let recipients = [own.certificate.as_path(); 64];
    let (source, message) = (path("source"), path("message"));
    pgp_encrypt_sign_file(&source, &message, &recipients, &own.unlocked, own.created).unwrap();
    let (key, created) = (&own.unlocked, own.created);
    pgp_decrypt_verify_file(&message, &path("out"), key, created, &own.certificate).unwrap();
    assert_eq!(fs::read(path("out")).unwrap(), b"text");
}

/// Encryption to `public` and the verdicts (default, strict) for a signature made at `at`.
fn verdicts(key: &SignedSecretKey, public: &SignedPublicKey, at: u32) -> [Option<Error>; 3] {
    let dir = tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    let (data, cert, sig, out) = (path("data"), path("cert"), path("sig"), path("out"));
    fs::write(&data, b"text").unwrap();
    let armored = public.to_armored_string(ArmorOptions::default());
    fs::write(&cert, armored.unwrap()).unwrap();
    let signature = pgp_fixture::config(&key.primary_key, SignatureType::Binary, at, vec![])
        .sign(&key.primary_key, &Password::empty(), &b"text"[..])
        .unwrap();
    let armored = DetachedSignature::new(signature).to_armored_string(ArmorOptions::default());
    fs::write(&sig, armored.unwrap()).unwrap();
    let encrypted = pgp_encrypt_file(&data, &out, &[&cert]).err();
    assert_eq!(out.exists(), encrypted.is_none());
    [
        encrypted,
        pgp_verify_file(&data, &sig, &cert).err(),
        pgp_verify_file_strict(&data, &sig, &cert).err(),
    ]
}

#[test]
fn expiry_and_revocation_follow_the_same_rules() {
    use pgp_fixture::{ago, direct, lasting, revoked, with_direct};
    let error = |field| Some(Error::InvalidInput { field });
    let key = pgp_fixture::key_of(KeyType::MlDsa87Ed448, KeyType::MlKem1024X448);

    let valid = with_direct(&key, vec![direct(&key, ago(100), vec![lasting(200)])]);
    assert_eq!(verdicts(&key, &valid, ago(50)), [None, None, None]);

    let expired = with_direct(&key, vec![direct(&key, ago(100), vec![lasting(60)])]);
    let (recipient, signer) = (error("certificate_expired"), error("signer_expired"));
    let before = verdicts(&key, &expired, ago(50));
    assert_eq!(before, [recipient.clone(), None, signer.clone()]);
    let after = verdicts(&key, &expired, ago(30));
    assert_eq!(after, [recipient, signer.clone(), signer]);

    let (recipient, signer) = (error("certificate_revoked"), error("signer_revoked"));
    let retired = revoked(&key, ago(40), Some(RevocationCode::KeyRetired));
    let before = verdicts(&key, &retired, ago(50));
    assert_eq!(before, [recipient.clone(), None, signer.clone()]);
    let compromised = revoked(&key, ago(40), Some(RevocationCode::KeyCompromised));
    let before = verdicts(&key, &compromised, ago(50));
    assert_eq!(before, [recipient, signer.clone(), signer]);
}

/// Creation time of both keys in RFC 9980, A.4.1.
const RFC_CREATED: u32 = 1_735_689_600;
/// Secret parts of the primary key (Ed448, ML-DSA-87) and the subkey (X448, ML-KEM-1024) in A.4.1.
// test-secret: kat: RFC 9980, A.4.1
const RFC_SECRET: &str = "\
    1e5ff5d8fceb33e0df19b522b58ddc18ddd702747af280f0978193dd9ab70973ba0ae7f9d1afe5f4fb0ead6ce2b1d386\
    f12bce1c7d50aa2dd5acf991e95957882af6196e33bb4e38d1042171289ff763f7764e321793f17fdc3da014e174cb41\
    7aaa5e00d73d36ff75b399f6586306c1d055af0ee1b03134ed336c1b172e50f8e8b379ec2a6287ae5ce9af7d604cb1c8\
    43ec2014a6a29bb5f6624ff1bccef14cd1372244c698b688269c160414ec75089b3ab9cd9a22632a09c45e4778998c8f\
    8b835396700cbfa4f4067fdb3c96cf02b7";

#[test]
fn rfc_9980_sample_message_decrypts_and_verifies() {
    let dir = tempdir().unwrap();
    let material: Vec<u8> = (0..RFC_SECRET.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&RFC_SECRET[at..at + 2], 16).unwrap())
        .collect();
    let sample = Some((&material[..], RFC_CREATED));
    let own = key(dir.path(), "own", PGP_HYBRID_LEVEL5, sample);
    let certificate = load_certificate(&own.certificate).unwrap();
    assert_eq!(
        certificate.fingerprint().to_string(),
        "0d7a8be1410cd68eed4845ab487b4b4cfaecd8ebad1a1166a84230499200ee20"
    );
    assert_eq!(
        certificate.public_subkeys[0].fingerprint().to_string(),
        "65090e147a8116ab7f62ab4ec7aae59d9e6532feb2af230c73cdc869fbc60c8f"
    );
    // PQKeep reads binary messages only.
    let armored = include_bytes!("data/rfc9980-a43-message.asc");
    let (message, out) = (dir.path().join("message"), dir.path().join("out"));
    fs::write(&message, dearmor(armored).unwrap()).unwrap();
    let (key, created) = (&own.unlocked, own.created);
    pgp_decrypt_verify_file(&message, &out, key, created, &own.certificate).unwrap();
    assert_eq!(fs::read(&out).unwrap(), b"Testing\n");
}
