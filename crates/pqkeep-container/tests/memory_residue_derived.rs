//! What a passphrase becomes: the Argon2id output, and the round keys and GHASH values that AES-256-GCM calculates from
//! it. None of them is found after unlocking a key file or after protecting data (#636). Control: a copy of each.

// Tests may use unwrap/expect.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../secretrun/tests/common/mod.rs"]
mod common;

use std::fs;
use std::path::Path;

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64ct::{Base64, Encoding};
use common::child;
use common::derived::{Form, aes256_gcm};
use common::key_search::deep;
use pqkeep_container::crypto::{SecretBytes, aead, kdf};
use pqkeep_container::envelope::{self, Overwrite};
use pqkeep_container::passphrase::{NewPassphrase, Passphrase};
use pqkeep_container::test_support::fixture::{KEY, key_file, min_params, new_passphrase};

const TEST: &str = "argon2id_output_and_derived_aes_keys_are_not_found_afterwards";

fn unlock(dir: &Path) {
    let (file, _) = envelope::load(&dir.join("key"), &[KEY]).unwrap();
    let passphrase = child::read_secret(&dir.join("pass"));
    let text = std::str::from_utf8(passphrase.expose()).unwrap();
    file.unlock(&Passphrase::new(text).unwrap()).unwrap();
}

/// The steps of `protect` with a known salt.
fn seal(dir: &Path) {
    let salt = fs::read(dir.join("salt")).unwrap();
    let passphrase = child::read_secret(&dir.join("pass"));
    let key = kdf::derive(&passphrase, &salt, &min_params()).unwrap();
    aead::seal(&key, &[0x11; 1024], b"aad").unwrap();
}

fn child(case: &str) {
    let (kind, dir) = child::kind_and_dir(case);
    deep(16, || match kind {
        "unlock" => unlock(dir),
        "seal" => seal(dir),
        _ => child::leave_copies(),
    });
    child::report();
}

/// Writes key file, salt and passphrase; returns the key that Argon2id derives.
fn fixture(dir: &Path) -> [u8; 32] {
    let pass = new_passphrase();
    let file = key_file(&pass, KEY);
    envelope::save(&file, &dir.join("key"), Overwrite::No).unwrap();
    let json: serde_json::Value = serde_json::from_str(&file.to_json().unwrap()).unwrap();
    let field = |at| Base64::decode_vec(json.pointer(at).unwrap().as_str().unwrap()).unwrap();
    let salt = field("/kdf/salt");
    let passphrase = pass.passphrase().expose();
    fs::write(dir.join("salt"), &salt).unwrap();
    fs::write(dir.join("pass"), passphrase).unwrap();
    let passphrase = SecretBytes::from_slice(passphrase).unwrap();
    let key = kdf::derive(&passphrase, &salt, &min_params()).unwrap();
    let key: [u8; 32] = key.expose().try_into().unwrap();
    // The key stream turns the ciphertext back: this really is the key of the file.
    let nonce = Nonce::try_from(&field("/cipher/nonce")[..]).unwrap();
    let mut data = field("/cipher/ciphertext")[..32].to_vec();
    Aes256Gcm::new(&key.into())
        .encrypt_inout_detached(&nonce, b"", data.as_mut_slice().into())
        .unwrap();
    let unlocked = file.unlock(pass.passphrase()).unwrap();
    assert!(
        data == unlocked.secret().expose(),
        "not the key of the file"
    );
    key
}

#[test]
fn argon2id_output_and_derived_aes_keys_are_not_found_afterwards() {
    if let Some(case) = child::case() {
        return child(&case);
    }
    let dir = tempfile::tempdir().unwrap();
    let key = fixture(dir.path());
    let mut forms = vec![Form::new("Argon2id output", false, &[key], 8)];
    forms.extend(aes256_gcm(&key));
    let case = |kind| format!("{kind} {}", dir.path().display());
    child::assert_all_found(TEST, &case("control"), &forms);
    child::assert_nothing_left(TEST, &case("unlock"), &forms);
    child::assert_nothing_left(TEST, &case("seal"), &forms);
}
