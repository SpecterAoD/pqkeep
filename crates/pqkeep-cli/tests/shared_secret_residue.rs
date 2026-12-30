//! The ML-KEM-768 shared secret of a file, and the seed that age expands for ML-KEM, are not found after decrypting with
//! age and `OpenPGP` (#636). Control: a copy of each. The secret of an encryption is not known to the test.

// Tests may use unwrap/expect.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../secretrun/tests/common/mod.rs"]
mod common;

use std::fs;
use std::path::Path;

use base64ct::{Base64Unpadded, Encoding};
use common::child;
use common::derived::Form;
use common::key_search::deep;
use ml_kem::{DecapsulationKey, MlKem768, Seed, kem::Decapsulate};
use pqkeep_cli::crypto::KeyAlgorithm;
use pqkeep_cli::envelope::{self, Overwrite, UnlockedKey};
use pqkeep_cli::passphrase::{NewPassphrase, Passphrase};
use pqkeep_cli::{AGE_HYBRID, PGP_HYBRID, age, openpgp};
use pqkeep_container::test_support::fixture::{key_file, new_passphrase};

const TEST: &str = "ml_kem_secrets_are_not_found_after_decryption";
const CIPHERTEXT: usize = 1088;
const SEED: usize = 64;

fn unlock(dir: &Path, algorithm: KeyAlgorithm) -> (UnlockedKey, u32) {
    let (file, _) = envelope::load(&dir.join("key"), &[algorithm]).unwrap();
    let passphrase = child::read_secret(&dir.join("pass"));
    let text = std::str::from_utf8(passphrase.expose()).unwrap();
    let key = file.unlock(&Passphrase::new(text).unwrap()).unwrap();
    (key, openpgp::created_secs(file.created_utc()).unwrap())
}

fn child(case: &str) {
    let (kind, dir) = child::kind_and_dir(case);
    let (source, target) = (dir.join("encrypted"), dir.join("restored"));
    deep(16, || match kind {
        "age" => age::age_decrypt_file(&source, &target, &unlock(dir, AGE_HYBRID).0).unwrap(),
        "openpgp" => {
            let (key, created) = unlock(dir, PGP_HYBRID);
            let _ = openpgp::pgp_decrypt_file(&source, &target, &key, created).unwrap();
        }
        _ => child::leave_copies(),
    });
    child::report();
}

/// Keccak-f[1600] (FIPS 202, 3.2 to 3.4).
fn keccak(lanes: &mut [u64; 25]) {
    let mut constant = 1u8;
    for _ in 0..24 {
        let sums: [u64; 5] = std::array::from_fn(|x| (0..5).fold(0, |s, y| s ^ lanes[x + 5 * y]));
        for (i, lane) in lanes.iter_mut().enumerate() {
            *lane ^= sums[(i + 4) % 5] ^ sums[(i + 1) % 5].rotate_left(1);
        }
        let (mut x, mut y, mut moved) = (1, 0, lanes[1]);
        for step in 1..=24u32 {
            (x, y) = (y, (2 * x + 3 * y) % 5);
            let turned = moved.rotate_left(step * (step + 1) / 2 % 64);
            moved = std::mem::replace(&mut lanes[x + 5 * y], turned);
        }
        for row in lanes.as_chunks_mut::<5>().0 {
            let old = *row;
            for x in 0..5 {
                row[x] ^= !old[(x + 1) % 5] & old[(x + 2) % 5];
            }
        }
        for bit in 0..7 {
            constant = (constant << 1) ^ ((constant >> 7) * 0x71);
            lanes[0] ^= u64::from(constant >> 1 & 1) << ((1 << bit) - 1);
        }
    }
}

/// X-Wing expands its seed of 32 bytes with SHAKE256; the first 64 are the ML-KEM seed.
fn ml_kem_seed(seed: &[u8]) -> Vec<u8> {
    let mut block = [0u8; 136];
    block[..32].copy_from_slice(seed);
    block[32] = 0x1F;
    block[135] = 0x80;
    let mut lanes = [0u64; 25];
    for (lane, bytes) in lanes.iter_mut().zip(block.as_chunks().0) {
        *lane = u64::from_le_bytes(*bytes);
    }
    keccak(&mut lanes);
    lanes[..SEED / 8]
        .iter()
        .flat_map(|lane| lane.to_le_bytes())
        .collect()
}

/// Decapsulates and makes sure that the ciphertext was accepted: for any other one the result depends on the second
/// half of the seed (FIPS 203, algorithm 18), so a wrong seed or ciphertext fails here.
fn shared_secret(seed: &[u8], ciphertext: &[u8]) -> [u8; 32] {
    let decapsulate = |seed: &[u8], ciphertext: &[u8]| -> [u8; 32] {
        let key = DecapsulationKey::<MlKem768>::from_seed(Seed::try_from(seed).unwrap());
        key.decapsulate_slice(ciphertext).unwrap().into()
    };
    let (mut other_seed, mut changed) = (seed.to_vec(), ciphertext.to_vec());
    other_seed[SEED - 1] ^= 1;
    changed[0] ^= 1;
    assert!(
        decapsulate(seed, &changed) != decapsulate(&other_seed, &changed),
        "control: rejected"
    );
    let secret = decapsulate(seed, ciphertext);
    assert!(
        secret == decapsulate(&other_seed, ciphertext),
        "not the ciphertext of this key"
    );
    secret
}

/// Writes key file and passphrase of a new key.
fn new_key(dir: &Path, algorithm: KeyAlgorithm) -> (UnlockedKey, u32) {
    let pass = new_passphrase();
    let file = key_file(&pass, algorithm);
    envelope::save(&file, &dir.join("key"), Overwrite::No).unwrap();
    fs::write(dir.join("pass"), pass.passphrase().expose()).unwrap();
    fs::write(dir.join("source"), b"message").unwrap();
    unlock(dir, algorithm)
}

/// ML-KEM seed and ciphertext of a file encrypted with age.
fn age_file(dir: &Path) -> (Vec<u8>, Vec<u8>) {
    let (key, _) = new_key(dir, AGE_HYBRID);
    let (file, _) = envelope::load(&dir.join("key"), &[AGE_HYBRID]).unwrap();
    let recipient = age::age_key::recipient(file.public_key()).unwrap();
    let encrypted = dir.join("encrypted");
    age::age_encrypt_file(&dir.join("source"), &encrypted, &[&recipient]).unwrap();
    let message = fs::read(encrypted).unwrap();
    let header = String::from_utf8_lossy(&message);
    let argument = header.split_once("-> mlkem768x25519 ").unwrap().1;
    let sent = Base64Unpadded::decode_vec(argument.lines().next().unwrap()).unwrap();
    let seed = ml_kem_seed(key.secret().expose());
    (seed, sent[..CIPHERTEXT].to_vec())
}

/// The same for `OpenPGP`: the recipient packet comes first (RFC 9580, 5.1.2; RFC 9980, 4.3).
fn pgp_file(dir: &Path) -> (Vec<u8>, Vec<u8>) {
    let (key, created) = new_key(dir, PGP_HYBRID);
    let (certificate, encrypted) = (dir.join("certificate"), dir.join("encrypted"));
    openpgp::pgp_export(&key, created, "residue", 730, &certificate).unwrap();
    openpgp::pgp_encrypt_file(&dir.join("source"), &encrypted, &[&certificate]).unwrap();
    let message = fs::read(encrypted).unwrap();
    // Tag and length, then version, key version and fingerprint, algorithm, X25519.
    let packet = &message[3..];
    assert!(message[0] == 0xC1 && packet[..2] == [6, 33] && packet[35] == 35);
    let secret = key.secret().expose();
    let seed = secret[secret.len() - SEED..].to_vec();
    (seed, packet[36 + 32..][..CIPHERTEXT].to_vec())
}

#[test]
fn ml_kem_secrets_are_not_found_after_decryption() {
    if let Some(case) = child::case() {
        return child(&case);
    }
    for (kind, file) in [
        ("age", age_file as fn(&Path) -> (Vec<u8>, Vec<u8>)),
        ("openpgp", pgp_file),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (seed, ciphertext) = file(dir.path());
        let secret = shared_secret(&seed, &ciphertext);
        let forms = [
            Form::new("ML-KEM shared secret", false, &[secret], 8),
            Form::new("ML-KEM seed", false, &[seed], 8),
        ];
        let case = |kind| format!("{kind} {}", dir.path().display());
        child::assert_all_found(TEST, &case("control"), &forms);
        child::assert_nothing_left(TEST, &case(kind), &forms);
        assert_eq!(fs::read(dir.path().join("restored")).unwrap(), b"message");
    }
}
