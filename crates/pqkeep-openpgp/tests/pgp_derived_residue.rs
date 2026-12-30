//! What a session key becomes: the message key from HKDF, and the round keys and GHASH values that AES-256 calculates from
//! it. None of them is found after decrypting with OCB and GCM (#636). Control: a copy of each.
#![allow(clippy::unwrap_used)]

#[path = "../../secretrun/tests/common/mod.rs"]
mod common;
#[allow(dead_code)] // the own key has no key file there
mod pgp_message;

use std::fs;
use std::path::Path;

use bytes::BytesMut;
use common::child;
use common::derived::{Form, aes256_gcm};
use common::key_search::deep;
use hkdf::Hkdf;
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp_message::{encrypted, literal};
use pqkeep_container::envelope::{self, Overwrite, UnlockedKey};
use pqkeep_container::passphrase::{NewPassphrase, Passphrase};
use pqkeep_container::test_support::fixture::{key_file, new_passphrase};
use pqkeep_openpgp::PGP_HYBRID;
use sha2::Sha256;

const TEST: &str = "hkdf_output_and_derived_aes_keys_are_not_found_after_decryption";
const TAG: usize = 16;

fn unlock(dir: &Path) -> (UnlockedKey, u32) {
    let (file, _) = envelope::load(&dir.join("key"), &[PGP_HYBRID]).unwrap();
    let passphrase = child::read_secret(&dir.join("pass"));
    let text = std::str::from_utf8(passphrase.expose()).unwrap();
    let key = file.unlock(&Passphrase::new(text).unwrap()).unwrap();
    let created = pqkeep_openpgp::created_secs(file.created_utc()).unwrap();
    (key, created)
}

fn child(case: &str) {
    let (kind, dir) = child::kind_and_dir(case);
    deep(16, || {
        if kind == "control" {
            return child::leave_copies();
        }
        let (key, created) = unlock(dir);
        let (source, target) = (dir.join(kind), dir.join("restored"));
        let _ = pqkeep_openpgp::pgp_decrypt_file(&source, &target, &key, created).unwrap();
    });
    child::report();
}

/// Message key of the SEIPD v2 packet `body` (RFC 9580, 5.13.2). Opens the first chunk with it as proof.
fn message_key(session: &[u8; 32], body: &[u8], aead: AeadAlgorithm, packets: &[u8]) -> [u8; 32] {
    let (header, rest) = body.split_at(4);
    let (salt, chunks) = rest.split_at(32);
    let info = [&[0xD2], header].concat();
    let mut nonce = vec![0; aead.nonce_size().unwrap()];
    let prefix = nonce.len() - 8;
    let mut out = vec![0; 32 + prefix];
    let hkdf = Hkdf::<Sha256>::new(Some(salt), session);
    hkdf.expand(&info, &mut out).unwrap();
    nonce[..prefix].copy_from_slice(&out[32..]);
    let mut first = BytesMut::from(&chunks[..chunks.len() - TAG]);
    let aes = SymmetricKeyAlgorithm::AES256;
    aead.decrypt_in_place(&aes, &out[..32], &nonce, &info, &mut first)
        .unwrap();
    assert!(first == *packets, "not the key of the message");
    out[..32].try_into().unwrap()
}

/// Writes a message; returns the forms of its keys.
fn message(dir: &Path, name: &str, aead: AeadAlgorithm) -> Vec<Form> {
    let session = pqkeep_container::crypto::rng::array().unwrap();
    let packets = literal(1024);
    let certificate = dir.join("certificate");
    let (head, body) = encrypted(&certificate, &session, &packets, aead, ChunkSize::C4KiB);
    let length = u32::try_from(body.len()).unwrap().to_be_bytes();
    let message = [&head[..], &[0xD2, 0xFF], &length, &body].concat();
    fs::write(dir.join(name), message).unwrap();
    let key = message_key(&session, &body, aead, &packets);
    let mut forms = vec![
        Form::new("session key", false, &[session], 8),
        Form::new("message key", false, &[key], 8),
    ];
    forms.extend(aes256_gcm(&key));
    forms
}

#[test]
fn hkdf_output_and_derived_aes_keys_are_not_found_after_decryption() {
    if let Some(case) = child::case() {
        return child(&case);
    }
    let dir = tempfile::tempdir().unwrap();
    let pass = new_passphrase();
    let file = key_file(&pass, PGP_HYBRID);
    envelope::save(&file, &dir.path().join("key"), Overwrite::No).unwrap();
    fs::write(dir.path().join("pass"), pass.passphrase().expose()).unwrap();
    let (key, created) = unlock(dir.path());
    let certificate = dir.path().join("certificate");
    pqkeep_openpgp::pgp_export(&key, created, "residue", 730, &certificate).unwrap();
    let case = |kind| format!("{kind} {}", dir.path().display());
    for (name, aead) in [("ocb", AeadAlgorithm::Ocb), ("gcm", AeadAlgorithm::Gcm)] {
        let forms = message(dir.path(), name, aead);
        child::assert_all_found(TEST, &case("control"), &forms);
        child::assert_nothing_left(TEST, &case(name), &forms);
        let restored = dir.path().join("restored");
        assert_eq!(fs::read(&restored).unwrap(), [b'a'; 1024]);
        fs::remove_file(restored).unwrap();
    }
}
