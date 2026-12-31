//! What age derives for a file: the X-Wing shared secret, the HPKE secret and wrap key, the file key, the payload key and
//! the key of the header MAC. None of them is found after encrypting or decrypting (#663). Control: a copy of each.

// Tests may use unwrap/expect.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../secretrun/tests/common/mod.rs"]
mod common;

use std::fs;
use std::path::Path;

use base64ct::{Base64Unpadded, Encoding};
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit as _};
use common::child;
use common::derived::Form;
use common::key_search::deep;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use pqkeep_age::{AGE_HYBRID, age_decrypt_file, age_encrypt_file, age_key};
use pqkeep_container::envelope::{self, Overwrite, UnlockedKey};
use pqkeep_container::passphrase::{NewPassphrase, Passphrase};
use pqkeep_container::test_support::fixture::{key_file, new_passphrase};
use sha2::Sha256;
use x_wing::{Decapsulate, DecapsulationKey};

const TEST: &str = "keys_derived_for_a_file_are_not_found_afterwards";
const MESSAGE: &[u8] = b"message";
/// X-Wing, HKDF-SHA256, ChaCha20-Poly1305 (RFC 9180, 5.1).
const SUITE: &[u8] = b"HPKE\x64\x7A\x00\x01\x00\x03";

fn unlock(dir: &Path) -> UnlockedKey {
    let (file, _) = envelope::load(&dir.join("key"), &[AGE_HYBRID]).unwrap();
    let passphrase = child::read_secret(&dir.join("pass"));
    let text = std::str::from_utf8(passphrase.expose()).unwrap();
    file.unlock(&Passphrase::new(text).unwrap()).unwrap()
}

fn encrypt(dir: &Path) {
    let (file, _) = envelope::load(&dir.join("key"), &[AGE_HYBRID]).unwrap();
    let recipient = age_key::recipient(file.public_key()).unwrap();
    age_encrypt_file(&dir.join("source"), &dir.join("encrypted"), &[&recipient]).unwrap();
}

fn child(case: &str) {
    let (kind, dir) = child::kind_and_dir(case);
    deep(16, || match kind {
        "decrypt" => {
            let (source, target) = (dir.join("encrypted"), dir.join("restored"));
            age_decrypt_file(&source, &target, &unlock(dir)).unwrap();
        }
        _ => encrypt(dir),
    });
    if kind != "decrypt" {
        child::receive_patterns();
    }
    if kind == "control" {
        child::leave_copies();
    }
    child::report();
}

fn hkdf(salt: &[u8], secret: &[u8], info: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    let hkdf = Hkdf::<Sha256>::new(Some(salt), secret);
    hkdf.expand(info, &mut out).unwrap();
    out
}

fn labeled_extract(salt: &[u8], label: &[u8], value: &[u8]) -> [u8; 32] {
    let input = [b"HPKE-v1", SUITE, label, value].concat();
    Hkdf::<Sha256>::extract(Some(salt), &input).0.into()
}

/// Secret, key and nonce of HPKE in base mode (RFC 9180, 5.1).
fn key_schedule(shared: &[u8], info: &[u8]) -> ([u8; 32], [u8; 32], [u8; 12]) {
    let context = [
        &[0][..],
        &labeled_extract(b"", b"psk_id_hash", b""),
        &labeled_extract(b"", b"info_hash", info),
    ]
    .concat();
    let secret = labeled_extract(shared, b"secret", b"");
    let hkdf = Hkdf::<Sha256>::from_prk(&secret).unwrap();
    let expand = |label: &[u8], out: &mut [u8]| {
        let length = [0, u8::try_from(out.len()).unwrap()];
        let info = [&length, &b"HPKE-v1"[..], SUITE, label, &context].concat();
        hkdf.expand(&info, out).unwrap();
    };
    let (mut key, mut nonce) = ([0; 32], [0; 12]);
    expand(b"key", &mut key);
    expand(b"base_nonce", &mut nonce);
    (secret, key, nonce)
}

fn open(key: &[u8; 32], nonce: [u8; 12], sealed: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(&(*key).into());
    cipher.decrypt(&nonce.into(), sealed).expect("wrong key")
}

/// Calculates the keys of the encrypted file from the X-Wing seed, as the age specification describes them. Each one is
/// proven: it opens the stanza or the payload or confirms the header.
fn forms(dir: &Path) -> Vec<Form> {
    let key = unlock(dir);
    let file = fs::read(dir.join("encrypted")).unwrap();
    let end = file.windows(5).position(|w| w == b"\n--- ").unwrap() + 5;
    let header = std::str::from_utf8(&file[..end]).unwrap();
    let mut stanza = header.split_once("-> mlkem768x25519 ").unwrap().1.lines();
    let mut decoded = || Base64Unpadded::decode_vec(stanza.next().unwrap()).unwrap();
    let (sent, wrapped) = (decoded(), decoded());
    let seed: [u8; 32] = key.secret().expose().try_into().unwrap();
    let ciphertext = sent[..].try_into().unwrap();
    let shared: [u8; 32] = DecapsulationKey::from(seed).decapsulate(&ciphertext).into();
    let info = b"age-encryption.org/mlkem768x25519";
    let (secret, wrap, nonce) = key_schedule(&shared, info);
    let file_key = open(&wrap, nonce, &wrapped);

    let mac_key = hkdf(b"", &file_key, b"header");
    let mut mac = Hmac::<Sha256>::new_from_slice(&mac_key).unwrap();
    mac.update(&file[..end - 1]);
    let (sent, rest) = file[end..].split_at(43);
    let sent = Base64Unpadded::decode_vec(std::str::from_utf8(sent).unwrap()).unwrap();
    mac.verify_slice(&sent).expect("wrong key of the header");

    let (nonce, chunk) = rest[1..].split_at(16);
    let payload = hkdf(nonce, &file_key, b"payload");
    // The first chunk is the last one.
    let last = std::array::from_fn(|i| u8::from(i == 11));
    assert_eq!(open(&payload, last, chunk), MESSAGE);

    let pads = [0x36, 0x5C].map(|pad| mac_key.map(|b| b ^ pad));
    vec![
        Form::new("X-Wing shared secret", false, &[shared], 8),
        Form::new("HPKE secret", false, &[secret], 8),
        Form::new("wrap key", false, &[wrap], 8),
        Form::new("file key", false, &[file_key], 8),
        Form::new("header MAC key", false, &[mac_key], 8),
        Form::new("header MAC key with the pads of HMAC", false, &pads, 8),
        Form::new("payload key", false, &[payload], 8),
    ]
}

#[test]
fn keys_derived_for_a_file_are_not_found_afterwards() {
    if let Some(case) = child::case() {
        return child(&case);
    }
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let pass = new_passphrase();
    let file = key_file(&pass, AGE_HYBRID);
    envelope::save(&file, &dir.join("key"), Overwrite::No).unwrap();
    fs::write(dir.join("pass"), pass.passphrase().expose()).unwrap();
    fs::write(dir.join("source"), MESSAGE).unwrap();
    let case = |kind| format!("{kind} {}", dir.display());
    let encrypted = dir.join("encrypted");
    child::assert_all_found_later(TEST, &case("control"), || forms(dir));
    fs::remove_file(&encrypted).unwrap();
    child::assert_nothing_left_later(TEST, &case("encrypt"), || forms(dir));
    child::assert_nothing_left(TEST, &case("decrypt"), &forms(dir));
    assert_eq!(fs::read(dir.join("restored")).unwrap(), MESSAGE);
}
