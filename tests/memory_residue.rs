//! DE: Rückstandstest (#385): Nach `ML-KEM-1024`, `ML-DSA-87`, `AES-256-GCM` und `Argon2id` über die echten Pfade von `PQKeep` liegt kein
//! Seed, Schlüssel, keine Passphrase und kein abgeleitetes Geheimnis außerhalb gesperrter Seiten im Prozess – weder
//! solange die Objekte leben noch nach dem Freigeben. Suche über 16-Byte-Muster, nur invertiert gespeichert, mit
//! Positivkontrolle. Der Stack des Testthreads wird nicht bewertet. Ein Test pro Datei, da der Speicher prozessweit ist.
//! EN: Residue test (#385): after `ML-KEM-1024`, `ML-DSA-87`, `AES-256-GCM` and `Argon2id` through PQKeep's real paths, no seed,
//! key, passphrase or derived secret lies outside locked pages in the process – neither while the objects live nor after
//! release. Search by 16-byte patterns stored inverted only, with a positive control. The test thread's stack is not
//! judged. One test per file because memory is process-wide.

// DE: Tests dürfen unwrap/expect nutzen. EN: Tests may use unwrap/expect.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation
)]
#![cfg(any(target_os = "linux", windows))]

mod common;

use common::residue::{Hits, inverted, scan};
use pqkeep::crypto::{DsaAlgorithm, KemAlgorithm, aead, dsa, kdf, kem};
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

fn kem_case() -> Case {
    let seed: [u8; 64] = pattern(0x40, 13);
    let pair = kem::from_seed(KemAlgorithm::MlKem1024, &seed).expect("from_seed (RLIMIT_MEMLOCK?)");
    let encapsulated =
        kem::encapsulate(KemAlgorithm::MlKem1024, &pair.public_key).expect("encapsulate");
    let secret = kem::decapsulate(KemAlgorithm::MlKem1024, &seed, &encapsulated.ciphertext)
        .expect("decapsulate");
    let needles = vec![
        ("seed", inverted(&seed[..PATTERN])),
        ("decapsulated secret", inverted(&secret.expose()[..PATTERN])),
    ];
    Case {
        name: "ML-KEM-1024",
        needles,
        alive: Box::new((pair, encapsulated, secret)),
    }
}

/// DE: Der geheime Wert K aus dem expandierten Schlüssel (nur invertiert behalten, Rohwert sofort überschrieben).
/// EN: The secret value K of the expanded key (only the inverted form is kept, the raw value is overwritten at once).
#[allow(deprecated)]
fn dsa_k_needle(seed: &[u8; 32]) -> Vec<u8> {
    use ml_dsa::{MlDsa87, SigningKey};
    let key = SigningKey::<MlDsa87>::from_seed(&ml_dsa::Seed::try_from(&seed[..]).expect("seed"));
    let mut expanded = key.expanded_key().to_expanded();
    let needle = inverted(&expanded[32..32 + PATTERN]);
    expanded.fill(0);
    needle
}

fn dsa_case() -> Case {
    let seed: [u8; 32] = pattern(0x91, 11);
    let needles = vec![
        ("seed", inverted(&seed[..PATTERN])),
        ("secret value K", dsa_k_needle(&seed)),
    ];
    let pair = dsa::from_seed(DsaAlgorithm::MlDsa87, &seed).expect("from_seed (RLIMIT_MEMLOCK?)");
    let signature = dsa::sign(DsaAlgorithm::MlDsa87, &seed, b"message", b"ctx").expect("sign");
    Case {
        name: "ML-DSA-87",
        needles,
        alive: Box::new((pair, signature)),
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
    for make in [kem_case, dsa_case, aead_case, kdf_case] {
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
