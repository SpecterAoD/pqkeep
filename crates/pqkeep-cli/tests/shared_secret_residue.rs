//! The ML-KEM-768 shared secret of a file, and the seed that age expands for ML-KEM, are not found after decrypting with
//! age and `OpenPGP` (#636), nor the shared secret after encrypting (#663). Control: a copy of each.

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

const DECRYPTION: &str = "ml_kem_secrets_are_not_found_after_decryption";
const ENCRYPTION: &str = "ml_kem_shared_secret_is_not_found_after_encryption";
const CIPHERTEXT: usize = 1088;
const SEED: usize = 64;

fn unlock(dir: &Path, algorithm: KeyAlgorithm) -> (UnlockedKey, u32) {
    let (file, _) = envelope::load(&dir.join("key"), &[algorithm]).unwrap();
    let passphrase = child::read_secret(&dir.join("pass"));
    let text = std::str::from_utf8(passphrase.expose()).unwrap();
    let key = file.unlock(&Passphrase::new(text).unwrap()).unwrap();
    (key, openpgp::created_secs(file.created_utc()).unwrap())
}

fn decryption(case: &str) {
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

/// The patterns come afterwards: only the encrypted file tells the parent the shared secret.
fn encryption(case: &str) {
    let (kind, dir) = child::kind_and_dir(case);
    deep(16, || match kind.trim_end_matches("-control") {
        "age" => age_encrypt(dir),
        _ => pgp_encrypt(dir),
    });
    child::receive_patterns();
    if kind.ends_with("-control") {
        child::leave_copies();
    }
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

fn age_encrypt(dir: &Path) {
    let (file, _) = envelope::load(&dir.join("key"), &[AGE_HYBRID]).unwrap();
    let recipient = age::age_key::recipient(file.public_key()).unwrap();
    age::age_encrypt_file(&dir.join("source"), &dir.join("encrypted"), &[&recipient]).unwrap();
}

fn pgp_encrypt(dir: &Path) {
    let certificate = dir.join("certificate");
    openpgp::pgp_encrypt_file(&dir.join("source"), &dir.join("encrypted"), &[&certificate])
        .unwrap();
}

/// ML-KEM ciphertext of a file encrypted with age.
fn age_ciphertext(dir: &Path) -> Vec<u8> {
    let message = fs::read(dir.join("encrypted")).unwrap();
    let header = String::from_utf8_lossy(&message);
    let argument = header.split_once("-> mlkem768x25519 ").unwrap().1;
    let sent = Base64Unpadded::decode_vec(argument.lines().next().unwrap()).unwrap();
    sent[..CIPHERTEXT].to_vec()
}

/// The same for `OpenPGP`: the recipient packet comes first (RFC 9580, 5.1.2; RFC 9980, 4.3).
fn pgp_ciphertext(dir: &Path) -> Vec<u8> {
    let message = fs::read(dir.join("encrypted")).unwrap();
    // Tag and length, then version, key version and fingerprint, algorithm, X25519.
    let packet = &message[3..];
    assert!(message[0] == 0xC1 && packet[..2] == [6, 33] && packet[35] == 35);
    packet[36 + 32..][..CIPHERTEXT].to_vec()
}

/// A new age key; returns its ML-KEM seed.
fn age_key(dir: &Path) -> Vec<u8> {
    ml_kem_seed(new_key(dir, AGE_HYBRID).0.secret().expose())
}

/// A new `OpenPGP` key with certificate; returns its ML-KEM seed.
fn pgp_key(dir: &Path) -> Vec<u8> {
    let (key, created) = new_key(dir, PGP_HYBRID);
    openpgp::pgp_export(&key, created, "residue", 730, &dir.join("certificate")).unwrap();
    let secret = key.secret().expose();
    secret[secret.len() - SEED..].to_vec()
}

struct Format {
    kind: &'static str,
    key: fn(&Path) -> Vec<u8>,
    encrypt: fn(&Path),
    ciphertext: fn(&Path) -> Vec<u8>,
}

const FORMATS: [Format; 2] = [
    Format {
        kind: "age",
        key: age_key,
        encrypt: age_encrypt,
        ciphertext: age_ciphertext,
    },
    Format {
        kind: "openpgp",
        key: pgp_key,
        encrypt: pgp_encrypt,
        ciphertext: pgp_ciphertext,
    },
];

#[test]
fn ml_kem_secrets_are_not_found_after_decryption() {
    if let Some(case) = child::case() {
        return decryption(&case);
    }
    for format in FORMATS {
        let dir = tempfile::tempdir().unwrap();
        let seed = (format.key)(dir.path());
        (format.encrypt)(dir.path());
        let secret = shared_secret(&seed, &(format.ciphertext)(dir.path()));
        let forms = [
            Form::new("ML-KEM shared secret", false, &[secret], 8),
            Form::new("ML-KEM seed", false, &[seed], 8),
        ];
        let case = |kind| format!("{kind} {}", dir.path().display());
        child::assert_all_found(DECRYPTION, &case("control"), &forms);
        child::assert_nothing_left(DECRYPTION, &case(format.kind), &forms);
        assert_eq!(fs::read(dir.path().join("restored")).unwrap(), b"message");
    }
}

#[test]
fn ml_kem_shared_secret_is_not_found_after_encryption() {
    if let Some(case) = child::case() {
        return encryption(&case);
    }
    for format in FORMATS {
        let dir = tempfile::tempdir().unwrap();
        let seed = (format.key)(dir.path());
        let forms = || {
            let secret = shared_secret(&seed, &(format.ciphertext)(dir.path()));
            vec![Form::new("ML-KEM shared secret", false, &[secret], 8)]
        };
        let case = |suffix| format!("{}{suffix} {}", format.kind, dir.path().display());
        child::assert_all_found_later(ENCRYPTION, &case("-control"), forms);
        fs::remove_file(dir.path().join("encrypted")).unwrap();
        child::assert_nothing_left_later(ENCRYPTION, &case(""), forms);
    }
}
