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
use common::residue::{StackProbe, scan};

fn byte(index: usize) -> u8 {
    0x37 ^ u8::try_from(index).unwrap().wrapping_mul(13)
}

fn inverted_pattern() -> Vec<u8> {
    (0..16).map(|index| !byte(index)).collect()
}

fn child(root: &Path) {
    let needle = inverted_pattern();
    let mut stack = StackProbe::new();
    let recipient = fs::read_to_string(root.join("recipient")).unwrap();
    let source = root.join("source");
    let encrypted = root.join("encrypted");
    let restored = root.join("restored");
    pqkeep::files::age_encrypt_file(&source, &encrypted, &[recipient.trim()]).unwrap();
    assert_eq!(scan(&[&needle])[0].open, 0, "encrypt plaintext residue");
    assert_eq!(stack.count(&needle), 0, "encrypt stack residue");
    pqkeep::files::age_decrypt_file(&encrypted, &restored, &root.join("identity")).unwrap();
    assert_eq!(scan(&[&needle])[0].open, 0, "decrypt plaintext residue");
    assert_eq!(stack.count(&needle), 0, "decrypt stack residue");
}

#[test]
fn product_age_file_path_leaves_no_plaintext_in_unlocked_memory() {
    if let Some(root) = std::env::var_os("PQKEEP_AGE_RESIDUE_CHILD") {
        child(Path::new(&root));
        return;
    }
    let needle = inverted_pattern();
    let mut control: Vec<u8> = (0..16).map(byte).collect();
    assert!(scan(&[&needle])[0].open > 0, "scanner positive control");
    control.fill(0);
    drop(control);

    let root = tempfile::tempdir().unwrap();
    let identity = age::pq::Identity::generate();
    fs::write(
        root.path().join("identity"),
        identity.to_string().expose_secret(),
    )
    .unwrap();
    fs::set_permissions(
        root.path().join("identity"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    fs::write(
        root.path().join("recipient"),
        identity.to_public().to_string(),
    )
    .unwrap();
    let plain: Vec<u8> = (0..65_537).map(|index| byte(index % 16)).collect();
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
