//! DE: Unbeaufsichtigter Betrieb (S3): `--passphrase-file` (auch außerhalb des Arbeitsordners, also
//! mit Sandbox-Freigabe), Rechteprüfung, Konflikt mit `--passphrase-stdin`, `--batch` fragt nie.
//! EN: Unattended operation (S3): `--passphrase-file` (also outside the working folder, i.e. with
//! sandbox access), permission check, conflict with `--passphrase-stdin`, `--batch` never prompts.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use pqkeep::crypto::age_key;
use pqkeep::envelope;

fn run(dir: &Path, args: &[&str]) -> (i32, String, String) {
    let mut full = vec!["--lang", "en"];
    full.extend_from_slice(args);
    common::pqkeep(&full, "", dir)
}

/// DE: Passphrase-Datei in eigenem Ordner. EN: Passphrase file in its own folder.
fn pass_file(root: &Path, mode: u32) -> PathBuf {
    let secrets = root.join("secrets");
    fs::create_dir_all(&secrets).unwrap();
    let path = secrets.join(format!("pass-{mode:o}"));
    let p = common::random_passphrase();
    fs::write(&path, format!("{}\n", p.as_ref().expose_str())).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    path
}

/// Generates `<kind>.key.json` with a passphrase file.
fn keygen(dir: &Path, kind: &str, pf: &str) -> i32 {
    let out = format!("{kind}.key.json");
    let args = [
        kind,
        "keygen",
        "--name",
        "Backup",
        "--out",
        &out,
        "--passphrase-file",
        pf,
    ];
    run(dir, &args).0
}

#[test]
fn age_round_trip_with_a_passphrase_file_outside_the_work_folder() {
    let root = tempfile::tempdir().unwrap();
    let work = root.path().join("work");
    fs::create_dir(&work).unwrap();
    fs::write(work.join("dump.sql"), b"INSERT ...").unwrap();
    let pf = pass_file(root.path(), 0o400);
    let pf = pf.to_str().unwrap();
    assert_eq!(keygen(&work, "age", pf), 0);
    let (key, _) = envelope::load(&work.join("age.key.json"), &pqkeep::KEY_ALGORITHMS).unwrap();
    let recipient = age_key::recipient(key.public_key()).unwrap();
    let mut enc = vec!["--batch", "age", "encrypt", "dump.sql"];
    enc.extend(["--recipient", &recipient, "-o", "dump.age"]);
    let (code, _, err) = run(&work, &enc);
    assert_eq!(code, 0, "{err}");
    let mut dec = vec!["--batch", "age", "decrypt", "dump.age", "-k"];
    dec.extend(["age.key.json", "-o", "restored", "--passphrase-file", pf]);
    let (code, _, err) = run(&work, &dec);
    assert_eq!(code, 0, "{err}");
    assert_eq!(fs::read(work.join("restored")).unwrap(), b"INSERT ...");
}

#[test]
fn open_permissions_and_conflicts_are_rejected() {
    let root = tempfile::tempdir().unwrap();
    let open = pass_file(root.path(), 0o644);
    let ok = pass_file(root.path(), 0o600);
    let base = ["age", "keygen", "--name", "x", "--out", "k.key.json"];
    let args = [&base[..], &["--passphrase-file", open.to_str().unwrap()]].concat();
    let (code, _, err) = run(root.path(), &args);
    assert_eq!(code, 2);
    assert!(err.contains("chmod 600"), "{err}");
    let both = ["--passphrase-stdin", "--passphrase-file"];
    let args = [&base[..], &both, &[ok.to_str().unwrap()]].concat();
    let (code, _, err) = run(root.path(), &args);
    assert_eq!(code, 2);
    assert!(err.contains("mutually exclusive"), "{err}");
    assert!(!root.path().join("k.key.json").exists());
}

#[test]
fn batch_never_prompts() {
    let root = tempfile::tempdir().unwrap();
    let base = ["--batch", "age", "keygen", "--name", "A", "--out"];
    let args = [&base[..], &["age.key.json"]].concat();
    let (code, _, err) = run(root.path(), &args);
    assert_eq!(code, 2);
    assert!(err.contains("--batch"), "{err}");
    let pf = pass_file(root.path(), 0o600);
    let pf = pf.to_str().unwrap();
    assert_eq!(keygen(root.path(), "age", pf), 0);
    let again = [&args[..], &["--passphrase-file", pf, "--force"]].concat();
    let (code, _, err) = run(root.path(), &again);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("--batch"), "{err}");
}

#[test]
fn pgp_sign_uses_the_global_passphrase_file() {
    let root = tempfile::tempdir().unwrap();
    let pf = pass_file(root.path(), 0o600);
    let pf = pf.to_str().unwrap();
    assert_eq!(keygen(root.path(), "pgp", pf), 0);
    fs::write(root.path().join("a.txt"), b"x").unwrap();
    let mut sign = vec!["--batch", "pgp", "sign", "a.txt", "-k", "pgp.key.json"];
    sign.extend(["-o", "a.txt.asc", "--passphrase-file", pf]);
    let (code, _, err) = run(root.path(), &sign);
    assert_eq!(code, 0, "{err}");
    assert!(root.path().join("a.txt.asc").is_file());
}
