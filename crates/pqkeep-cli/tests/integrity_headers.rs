//! Integrity (#335, QA1-FMT-003): every byte of a small age file and of a small `OpenPGP` message is
//! flipped, header and body alike. Decryption fails for every byte, never publishes any output and
//! never leaves a temporary file.
#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::path::Path;

use pqkeep_cli::age::age_key;
use pqkeep_cli::crypto::KeyAlgorithm;
use pqkeep_cli::envelope::UnlockedKey;
use pqkeep_cli::{age, openpgp};

const PLAIN: &[u8] = b"integrity";

fn unlocked(algorithm: KeyAlgorithm) -> (UnlockedKey, u32) {
    let (file, pass) = common::key_file(algorithm);
    let created = openpgp::created_secs(file.created_utc()).unwrap();
    (file.unlock(pass.as_ref()).unwrap(), created)
}

/// Decrypts the untouched file (positive control), then every variant with one flipped byte.
fn every_byte(dir: &Path, sealed: &Path, decrypt: impl Fn(&Path, &Path) -> pqkeep_cli::Result<()>) {
    let good = fs::read(sealed).unwrap();
    let (input, out) = (dir.join("input"), dir.join("out"));
    fs::write(&input, &good).unwrap();
    decrypt(&input, &out).unwrap();
    assert_eq!(fs::read(&out).unwrap(), PLAIN);
    fs::remove_file(&out).unwrap();
    let before = common::dir_names(dir);
    for i in 0..good.len() {
        fs::write(&input, common::flip(&good, i)).unwrap();
        let result = decrypt(&input, &out);
        assert!(result.is_err(), "byte {i} of {} accepted", good.len());
        assert_eq!(common::dir_names(dir), before, "byte {i}: output or rest");
    }
}

#[test]
fn every_flipped_byte_of_an_age_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (plain, sealed) = (dir.path().join("plain"), dir.path().join("sealed.age"));
    fs::write(&plain, PLAIN).unwrap();
    let (key, _) = unlocked(pqkeep_cli::AGE_HYBRID);
    let recipient = age_key::recipient(&key.public_key).unwrap();
    age::age_encrypt_file(&plain, &sealed, &[&recipient]).unwrap();
    every_byte(dir.path(), &sealed, |i, o| {
        age::age_decrypt_file(i, o, &key)
    });
}

#[test]
fn every_flipped_byte_of_an_openpgp_message_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (plain, sealed) = (dir.path().join("plain"), dir.path().join("sealed.pgp"));
    let certificate = dir.path().join("cert.asc");
    fs::write(&plain, PLAIN).unwrap();
    let (key, created) = unlocked(pqkeep_cli::PGP_HYBRID);
    openpgp::pgp_export(&key, created, "Test <test@example.org>", 730, &certificate).unwrap();
    openpgp::pgp_encrypt_file(&plain, &sealed, &[&certificate]).unwrap();
    every_byte(dir.path(), &sealed, |i, o| {
        openpgp::pgp_decrypt_file(i, o, &key, created).map(|_| ())
    });
}
