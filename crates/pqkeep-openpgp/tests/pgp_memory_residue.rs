//! Process memory residue of the real `OpenPGP` file adapter (#479) in a fresh process.
#![allow(clippy::unwrap_used)]

#[path = "../../secretrun/tests/common/mod.rs"]
mod common;

use std::fs;
use std::path::Path;
use std::process::Command;

use common::residue::{StackProbe, inverted, scan};
use pqkeep_container::crypto::KeyAlgorithm;
use pqkeep_container::passphrase::NewPassphrase;
use pqkeep_container::test_support::fixture::{min_params, new_passphrase};
use pqkeep_openpgp::{PGP_HYBRID, PGP_HYBRID_LEVEL5};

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
    // Late tag failure after plaintext chunks have been read.
    let mut damaged = fs::read(encrypted).unwrap();
    *damaged.last_mut().unwrap() ^= 1;
    let tampered = root.join("tampered");
    let rejected = root.join("rejected");
    fs::write(&tampered, damaged).unwrap();
    assert!(
        pqkeep_openpgp::pgp_decrypt_file(&tampered, &rejected, &unlocked_key(root), created(root))
            .is_err()
    );
    assert!(
        !rejected.exists(),
        "failed authentication published plaintext"
    );
}

/// `prlimit` for the soft memlock limit of this process.
fn memlock(option: &str) -> String {
    let pid = std::process::id().to_string();
    let output = Command::new("prlimit")
        .args(["--pid", &pid, option, "--output=SOFT", "--noheadings"])
        .output()
        .unwrap();
    assert!(output.status.success(), "prlimit: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// rPGP clears the key itself, so a scan afterwards does not show where it was. Without locked memory `pgp_revoke` must
/// therefore fail (#650).
fn revoke_only_in_locked_memory(root: &Path, key: &pqkeep_container::envelope::UnlockedKey) {
    let target = root.join("revocation");
    let created = created(root);
    let revoke = || {
        let reason = pqkeep_openpgp::RevocationReason::Compromised;
        pqkeep_openpgp::pgp_revoke(key, created, reason, &target)
    };
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let capabilities = status.lines().find_map(|l| l.strip_prefix("CapEff:"));
    let capabilities = u64::from_str_radix(capabilities.unwrap().trim(), 16).unwrap();
    // CAP_IPC_LOCK: the limit does not apply.
    if capabilities & (1 << 14) == 0 {
        let soft = memlock("--memlock");
        memlock("--memlock=0:");
        let refused = revoke();
        memlock(&format!("--memlock={soft}:"));
        assert_eq!(refused, Err(pqkeep_container::Error::MemoryLock));
        assert!(!target.exists());
    } else {
        println!("NOT TESTED: revoke without locked memory (CAP_IPC_LOCK)");
    }
    revoke().unwrap();
}

fn child(root: &Path) {
    let needle = inverted_pattern();
    let boundary = inverted_boundary_pattern();
    // Keep only inverted key bytes in the child.
    let identity_needle = fs::read(root.join("identity-needle-inverted")).unwrap();
    let mut stack = StackProbe::new();
    let source = root.join("source");
    let encrypted = root.join("encrypted");
    let restored = root.join("restored");
    pqkeep_openpgp::pgp_encrypt_file(&source, &encrypted, &[root.join("cert.asc").as_path()])
        .unwrap();
    assert_no_residue("encrypt", &[&needle, &boundary], &mut stack);
    let key = unlocked_key(root);
    let _ = pqkeep_openpgp::pgp_decrypt_file(&encrypted, &restored, &key, created(root)).unwrap();
    drop(key);
    assert_no_residue(
        "decrypt",
        &[&needle, &boundary, &identity_needle],
        &mut stack,
    );
    let (signed, key) = (root.join("signed"), unlocked_key(root));
    let certificate = root.join("cert.asc");
    pqkeep_openpgp::pgp_encrypt_sign_file(&source, &signed, &[&certificate], &key, created(root))
        .unwrap();
    drop(key);
    assert_no_residue(
        "encrypt and sign",
        &[&needle, &boundary, &identity_needle],
        &mut stack,
    );
    let key = unlocked_key(root);
    revoke_only_in_locked_memory(root, &key);
    drop(key);
    assert_no_residue("revoke", &[&identity_needle], &mut stack);
    reject_tampered_tail(root, &encrypted);
    assert_no_residue(
        "failed decrypt",
        &[&needle, &boundary, &identity_needle],
        &mut stack,
    );
}

/// `ml_dsa` is the position of the ML-DSA seed in the key material.
fn write_identity_fixture(root: &Path, algorithm: KeyAlgorithm, ml_dsa: usize) {
    // OpenPGP material only in the PQKeep container (runtime passphrase).
    // Material on the heap so that the positive control finds it.
    let mut seed = vec![0u8; algorithm.secret_len()];
    getrandom_seed(&mut seed);
    // Control before page-locking work.
    // Part of the ML-DSA seed.
    let identity_needle = inverted(&seed[ml_dsa..ml_dsa + 16]);
    assert!(
        scan(&[&identity_needle])[0].open > 0,
        "identity scanner positive control"
    );
    let secret = pqkeep_container::crypto::SecretBytes::from_slice(&seed).unwrap();
    let public = algorithm.public_from_secret(&secret).unwrap();
    let pass = new_passphrase();
    let params = min_params();
    let meta = pqkeep_container::envelope::Metadata {
        name: "pgp residue".into(),
        organization: None,
        company: None,
        department: None,
        account_type: None,
    };
    let key = pqkeep_container::envelope::KeyFile::create(
        &pass, algorithm, &secret, &public, &meta, &params,
    )
    .unwrap();
    pqkeep_container::envelope::save(
        &key,
        &root.join("pgp.key.json"),
        pqkeep_container::envelope::Overwrite::No,
    )
    .unwrap();
    seed.fill(0);
    fs::write(root.join("pass"), pass.passphrase().expose_str()).unwrap();
    fs::write(root.join("identity-needle-inverted"), &identity_needle).unwrap();
    let key = unlocked_key(root);
    pqkeep_openpgp::pgp_export(
        &key,
        created(root),
        "pgp residue",
        730,
        &root.join("cert.asc"),
    )
    .unwrap();
}

fn locked_key(root: &Path) -> pqkeep_container::envelope::KeyFile {
    let known = [PGP_HYBRID, PGP_HYBRID_LEVEL5];
    let (key, _) = pqkeep_container::envelope::load(&root.join("pgp.key.json"), &known).unwrap();
    key
}

fn created(root: &Path) -> u32 {
    let key = locked_key(root);
    pqkeep_openpgp::created_secs(key.created_utc()).unwrap()
}

fn getrandom_seed(seed: &mut [u8]) {
    pqkeep_container::crypto::rng::fill(seed).unwrap();
}

fn unlocked_key(root: &Path) -> pqkeep_container::envelope::UnlockedKey {
    let pass = fs::read_to_string(root.join("pass")).unwrap();
    let key = locked_key(root);
    key.unlock(&pqkeep_container::passphrase::Passphrase::new(pass.trim()).unwrap())
        .unwrap()
}

#[test]
fn product_pgp_file_path_leaves_no_plaintext_in_unlocked_memory() {
    check(
        "product_pgp_file_path_leaves_no_plaintext_in_unlocked_memory",
        PGP_HYBRID,
        32,
    );
}

#[test]
fn level5_file_path_leaves_no_plaintext_in_unlocked_memory() {
    check(
        "level5_file_path_leaves_no_plaintext_in_unlocked_memory",
        PGP_HYBRID_LEVEL5,
        57,
    );
}

/// Runs the test `name` again in a fresh process with a key of `algorithm`.
fn check(name: &str, algorithm: KeyAlgorithm, ml_dsa: usize) {
    if let Some(root) = std::env::var_os("PQKEEP_PGP_RESIDUE_CHILD") {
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
    write_identity_fixture(root.path(), algorithm, ml_dsa);
    let mut plain: Vec<u8> = (0..131_073).map(|index| byte(index % 16)).collect();
    // Distinct pattern across the 64 KiB chunk boundary.
    plain[65_520..65_552].copy_from_slice(&(32..64).map(byte).collect::<Vec<_>>());
    assert!(
        scan(&[&boundary])[0].open > 0,
        "boundary scanner positive control"
    );
    fs::write(root.path().join("source"), &plain).unwrap();

    let result = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name])
        .env("PQKEEP_PGP_RESIDUE_CHILD", root.path())
        .status()
        .unwrap();
    assert!(result.success(), "pgp residue child failed");
    assert_eq!(fs::read(root.path().join("restored")).unwrap(), plain);
}
