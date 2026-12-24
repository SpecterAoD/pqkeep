//! Residue test (#385): after deriving age and `OpenPGP` public keys, `AES-256-GCM` and `Argon2id` through PQKeep's real
//! paths, no seed, key, passphrase or derived secret lies outside locked pages in the process – neither while the objects
//! live nor after release. Search by 16-byte patterns stored inverted only, with a positive control. The test thread's
//! stack is not judged. One test per file because memory is process-wide.

// DE: Tests dürfen unwrap/expect nutzen. EN: Tests may use unwrap/expect.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation
)]

mod common;

use common::residue::{Hits, inverted, scan};
use pqkeep::age::age_key;
use pqkeep::crypto::{aead, kdf};
use pqkeep::openpgp::pgp_key;
use std::any::Any;

const PATTERN: usize = 16;

/// DE: Ein Fall: Muster (invertiert, mit Namen) und die lebenden Objekte. EN: One case: patterns and live objects.
struct Case {
    name: &'static str,
    needles: Vec<(&'static str, Vec<u8>)>,
    alive: Box<dyn Any>,
}

fn pattern<const N: usize>(base: u8, step: u8) -> [u8; N] {
    std::array::from_fn(|i| base ^ (i as u8).wrapping_mul(step))
}

fn age_case() -> Case {
    let seed: [u8; age_key::SEED_LEN] = pattern(0x40, 13);
    let public = age_key::public_from_seed(&seed).expect("public_from_seed (RLIMIT_MEMLOCK?)");
    Case {
        name: "age X-Wing",
        needles: vec![
            ("seed", inverted(&seed[..PATTERN])),
            ("seed, second half", inverted(&seed[PATTERN..])),
        ],
        alive: Box::new(public),
    }
}

/// The four parts of the `OpenPGP` material: Ed25519, ML-DSA-65 seed, X25519, ML-KEM-768 seed.
fn pgp_case() -> Case {
    let secret: [u8; pgp_key::SECRET_LEN] = pattern(0x91, 11);
    let public = pgp_key::public_from_secret(&secret).expect("public_from_secret");
    let part = |from: usize| inverted(&secret[from..from + PATTERN]);
    Case {
        name: "OpenPGP",
        needles: vec![
            ("Ed25519 seed", part(0)),
            ("ML-DSA-65 seed", part(32)),
            ("X25519 key", part(64)),
            ("ML-KEM-768 seed", part(96)),
        ],
        alive: Box::new(public),
    }
}

fn aead_case() -> Case {
    let key: [u8; 32] = pattern(0xC0, 7);
    let plain: [u8; 48] = pattern(0x3C, 5);
    let sealed = aead::seal(&key, &plain, b"aad").expect("seal (RLIMIT_MEMLOCK?)");
    let opened = aead::open(&key, &sealed.nonce, &sealed.ciphertext, b"aad").expect("open");
    let needles = vec![
        ("key", inverted(&key[..PATTERN])),
        ("decrypted plaintext", inverted(&opened.expose()[..PATTERN])),
    ];
    Case {
        name: "AES-256-GCM",
        needles,
        alive: Box::new((sealed, opened)),
    }
}

fn kdf_case() -> Case {
    let passphrase: [u8; 32] = pattern(0x5A, 3);
    let params = kdf::KdfParams {
        memory_kib: kdf::MIN_MEMORY_KIB,
        iterations: kdf::MIN_ITERATIONS,
        parallelism: 1,
    };
    let key =
        kdf::derive(&passphrase, b"saltsaltsaltsalt", &params).expect("derive (RLIMIT_MEMLOCK?)");
    let needles = vec![
        ("passphrase", inverted(&passphrase[..PATTERN])),
        ("derived key", inverted(&key.expose()[..PATTERN])),
    ];
    Case {
        name: "Argon2id",
        needles,
        alive: Box::new(key),
    }
}

fn check(phase: &str, case: &Case) -> Vec<String> {
    let needles: Vec<&[u8]> = case.needles.iter().map(|(_, n)| n.as_slice()).collect();
    let results: Vec<Hits> = scan(&needles);
    let mut findings = Vec::new();
    for ((what, _), hits) in case.needles.iter().zip(results) {
        if hits.open > 0 {
            findings.push(format!(
                "{} {phase}: {what} outside locked memory x{} {:?}",
                case.name, hits.open, hits.places
            ));
        }
    }
    findings
}

#[test]
fn no_secret_outside_locked_memory() {
    // DE: Positivkontrolle: eine absichtliche Heap-Kopie muss gefunden werden, sonst taugt der Scanner nicht.
    // EN: Positive control: a deliberate heap copy must be found, otherwise the scanner is useless.
    let control = std::hint::black_box(vec![0x77u8; PATTERN]);
    assert!(
        scan(&[&inverted(&control)])[0].open >= 1,
        "scanner does not find a deliberate heap copy"
    );
    drop(control);

    // DE: Zweite Kontrolle: Kopien, die Seitengrenzen überspannen (Schrittweite 4093 teilt 4096 nicht).
    // EN: Second control: copies spanning page boundaries (stride 4093 does not divide 4096).
    let spanning = [0x5Du8; PATTERN];
    let mut block = std::hint::black_box(vec![0u8; 1 << 20]);
    let copies = block.len() / 4093 - 1;
    for k in 0..copies {
        block[k * 4093..k * 4093 + PATTERN].copy_from_slice(&spanning);
    }
    let found = scan(&[&inverted(&spanning)])[0].open;
    assert!(
        found >= copies,
        "scanner missed copies spanning page boundaries: {found} of {copies}"
    );
    drop(std::hint::black_box(block));

    let mut findings = Vec::new();
    for make in [age_case, pgp_case, aead_case, kdf_case] {
        let case = make();
        findings.extend(check("alive", &case));
        let Case {
            name,
            needles,
            alive,
        } = case;
        drop(alive);
        findings.extend(check(
            "after drop",
            &Case {
                name,
                needles,
                alive: Box::new(()),
            },
        ));
    }
    assert!(
        findings.is_empty(),
        "secrets outside locked memory:\n{}",
        findings.join("\n")
    );
}
