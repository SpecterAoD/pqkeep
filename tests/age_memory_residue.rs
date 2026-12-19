//! DE: Prozessrückstände des echten age-Dateiadapters in einem frischen Prozess.
//! EN: Process memory residue of the real age file adapter in a fresh process.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use age::secrecy::ExposeSecret;
use common::residue::{StackProbe, inverted, scan};

fn byte(index: usize) -> u8 {
    0x37 ^ u8::try_from(index).unwrap().wrapping_mul(13)
}

fn inverted_pattern() -> Vec<u8> {
    (0..16).map(|index| !byte(index)).collect()
}

fn inverted_boundary_pattern() -> Vec<u8> {
    (32..64).map(|index| !byte(index)).collect()
}

fn assert_no_residue(stage: &str, needles: &[&[u8]], stack: &mut StackProbe) {
    let hits = scan(needles);
    assert!(
        hits.iter().all(|hit| hit.open == 0),
        "{stage} unlocked residue: {hits:?}"
    );
    for (index, needle) in needles.iter().enumerate() {
        assert_eq!(stack.count(needle), 0, "{stage} stack residue {index}");
    }
}

fn reject_tampered_tail(root: &Path, encrypted: &Path) {
    // DE/EN: Später Tagfehler nach gelesenen Klartext-Chunks / late tag failure after plaintext chunks.
    let mut damaged = fs::read(encrypted).unwrap();
    *damaged.last_mut().unwrap() ^= 1;
    let tampered = root.join("tampered");
    let rejected = root.join("rejected");
    fs::write(&tampered, damaged).unwrap();
    assert!(pqkeep::files::age_decrypt_file(&tampered, &rejected, &root.join("identity")).is_err());
    assert!(
        !rejected.exists(),
        "failed authentication published plaintext"
    );
}

fn child(root: &Path) {
    let needle = inverted_pattern();
    let boundary = inverted_boundary_pattern();
    // DE/EN: Nur invertierte Schlüsselbytes im Kind halten / retain only inverted key bytes in child.
    let identity_needle = fs::read(root.join("identity-needle-inverted")).unwrap();
    let mut stack = StackProbe::new();
    let recipient = fs::read_to_string(root.join("recipient")).unwrap();
    let source = root.join("source");
    let encrypted = root.join("encrypted");
    let restored = root.join("restored");
    pqkeep::files::age_encrypt_file(&source, &encrypted, &[recipient.trim()]).unwrap();
    assert_no_residue("encrypt", &[&needle, &boundary], &mut stack);
    pqkeep::files::age_decrypt_file(&encrypted, &restored, &root.join("identity")).unwrap();
    assert_no_residue(
        "decrypt",
        &[&needle, &boundary, &identity_needle],
        &mut stack,
    );
    reject_tampered_tail(root, &encrypted);
    assert_no_residue(
        "failed decrypt",
        &[&needle, &boundary, &identity_needle],
        &mut stack,
    );
}

fn write_identity_fixture(root: &Path) {
    let identity = age::pq::Identity::generate();
    let serialized = identity.to_string();
    let key_bytes = serialized.expose_secret().as_bytes();
    assert!(key_bytes.len() >= 64);
    let middle = key_bytes.len() / 2;
    let identity_needle = inverted(&key_bytes[middle..middle + 32]);
    assert!(
        scan(&[&identity_needle])[0].open > 0,
        "identity scanner positive control"
    );
    fs::write(root.join("identity"), serialized.expose_secret()).unwrap();
    fs::write(root.join("identity-needle-inverted"), &identity_needle).unwrap();
    fs::set_permissions(root.join("identity"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(root.join("recipient"), identity.to_public().to_string()).unwrap();
}

#[test]
fn product_age_file_path_leaves_no_plaintext_in_unlocked_memory() {
    if let Some(root) = std::env::var_os("PQKEEP_AGE_RESIDUE_CHILD") {
        child(Path::new(&root));
        return;
    }
    let needle = inverted_pattern();
    let boundary = inverted_boundary_pattern();
    let mut control: Vec<u8> = (0..16).map(byte).collect();
    assert!(scan(&[&needle])[0].open > 0, "scanner positive control");
    control.fill(0);
    drop(control);

    let root = tempfile::tempdir().unwrap();
    write_identity_fixture(root.path());
    let mut plain: Vec<u8> = (0..131_073).map(|index| byte(index % 16)).collect();
    // DE/EN: Eindeutiges Muster über der 64-KiB-Chunk-Grenze / distinct cross-chunk marker.
    plain[65_520..65_552].copy_from_slice(&(32..64).map(byte).collect::<Vec<_>>());
    assert!(
        scan(&[&boundary])[0].open > 0,
        "boundary scanner positive control"
    );
    fs::write(root.path().join("source"), &plain).unwrap();

    let result = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "product_age_file_path_leaves_no_plaintext_in_unlocked_memory",
        ])
        .env("PQKEEP_AGE_RESIDUE_CHILD", root.path())
        .status()
        .unwrap();
    assert!(result.success(), "age residue child failed");
    assert_eq!(fs::read(root.path().join("restored")).unwrap(), plain);
}
