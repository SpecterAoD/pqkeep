//! CLI key commands: keygen → inspect → recipient/certificate → unlock; exit codes for weak
//! passphrase, existing target, missing file; overwriting only with --force --yes. Passphrases come
//! via stdin (never as an argument).

// DE: Tests dürfen unwrap/expect nutzen (auch in Hilfsfunktionen); Produktionscode nicht.
// EN: Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use pqkeep::crypto::age_key;
use pqkeep::envelope;
use pqkeep::security::Passphrase;

fn new_pass() -> String {
    common::random_passphrase().as_ref().expose_str().to_owned()
}

/// Generates the age key `max.key.json` via the CLI.
fn generate_max(dir: &std::path::Path, pass: &str) -> (String, String) {
    let mut args = vec!["--lang", "de", "age", "keygen", "--name", "Max Muster"];
    args.extend(["--organization", "Beispiel AG", "--out", "max.key.json"]);
    args.push("--passphrase-stdin");
    let (code, out, err) = common::pqkeep(&args, &format!("{pass}\n"), dir);
    assert_eq!(code, 0, "{err}");
    (out, err)
}

#[test]
fn generate_and_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let pass = new_pass();
    let (out, err) = generate_max(dir.path(), &pass);
    assert!(out.contains("Schlüssel gespeichert") && out.contains("AGE-MLKEM768X25519"));
    assert!(err.contains("nicht verschlüsselt"));
    let (key, _) =
        envelope::load(&dir.path().join("max.key.json"), &pqkeep::KEY_ALGORITHMS).unwrap();
    let unlocked = key.unlock(&Passphrase::new(&pass).unwrap()).unwrap();
    assert_eq!(unlocked.public_key, key.public_key());
}

#[test]
fn inspect_shows_metadata_not_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let pass = new_pass();
    generate_max(dir.path(), &pass);
    let (code, out, _) =
        common::pqkeep(&["--lang", "en", "inspect", "max.key.json"], "", dir.path());
    assert_eq!(code, 0);
    for expected in [
        "Key file",
        "AGE-MLKEM768X25519",
        "Max Muster",
        "Beispiel AG",
        "m=262144 KiB",
    ] {
        assert!(out.contains(expected), "{expected}: {out}");
    }
    assert!(
        !out.contains(&pass),
        "Passphrase nie ausgeben / never print passphrase"
    );
}

#[test]
fn age_recipient_matches_the_key_file() {
    let dir = tempfile::tempdir().unwrap();
    generate_max(dir.path(), &new_pass());
    let (key, _) =
        envelope::load(&dir.path().join("max.key.json"), &pqkeep::KEY_ALGORITHMS).unwrap();
    let expected = age_key::recipient(key.public_key()).unwrap();
    let args = ["age", "recipient", "max.key.json"];
    let (code, out, err) = common::pqkeep(&args, "", dir.path());
    assert_eq!(code, 0, "{err}");
    assert!(out.contains(&expected), "{out}");
}

#[test]
fn pgp_key_exports_a_usable_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let pass = format!("{}\n", new_pass());
    let mut args = vec!["pgp", "keygen", "--name", "Max <max@example.org>"];
    args.extend(["-o", "max.key.json", "--passphrase-stdin"]);
    let (code, _, err) = common::pqkeep(&args, &pass, dir.path());
    assert_eq!(code, 0, "{err}");
    let mut args = vec!["pgp", "export", "-k", "max.key.json", "-o", "max.asc"];
    args.push("--passphrase-stdin");
    let (code, _, err) = common::pqkeep(&args, &pass, dir.path());
    assert_eq!(code, 0, "{err}");
    assert!(pqkeep::openpgp::load_certificate(&dir.path().join("max.asc")).is_ok());
}

#[test]
fn weak_passphrase_exit_4_and_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let args = [
        "--lang",
        "en",
        "age",
        "keygen",
        "--name",
        "x",
        "--out",
        "k.json",
        "--passphrase-stdin",
    ];
    let (code, _, err) = common::pqkeep(&args, "password123\n", dir.path());
    assert_eq!(code, 4);
    assert!(err.contains("too short") && err.contains("Passphrase rejected"));
    assert!(!dir.path().join("k.json").exists());
}

#[test]
fn existing_target_exit_5_and_force_yes() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("k.json"), b"alt").unwrap();
    let pass = format!("{}\n", new_pass());
    let base = [
        "--lang",
        "de",
        "age",
        "keygen",
        "--name",
        "x",
        "--out",
        "k.json",
        "--passphrase-stdin",
    ];
    let (code, _, err) = common::pqkeep(&base, &pass, dir.path());
    assert_eq!(code, 5);
    assert!(err.contains("existiert bereits"));
    assert_eq!(std::fs::read(dir.path().join("k.json")).unwrap(), b"alt");

    // DE: --force ohne Terminal und ohne --yes wird verweigert. EN: --force without TTY/--yes refused.
    let mut forced = base.to_vec();
    forced.push("--force");
    let (code, _, _) = common::pqkeep(&forced, &pass, dir.path());
    assert_eq!(code, 2);
    forced.push("--yes");
    let (code, _, err) = common::pqkeep(&forced, &pass, dir.path());
    assert_eq!(code, 0, "{err}");
    assert!(envelope::load(&dir.path().join("k.json"), &pqkeep::KEY_ALGORITHMS).is_ok());
}

#[test]
fn missing_and_invalid_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let (code, _, err) = common::pqkeep(&["--lang", "de", "inspect", "fehlt.json"], "", dir.path());
    assert_eq!(code, 1);
    assert!(err.contains("nicht gefunden"));
    std::fs::write(dir.path().join("kaputt.json"), b"{}").unwrap();
    let (code, _, _) = common::pqkeep(&["inspect", "kaputt.json"], "", dir.path());
    assert_eq!(code, 1);
    let args = [
        "age",
        "keygen",
        "--name",
        "",
        "--out",
        "k.json",
        "--passphrase-stdin",
    ];
    let (code, _, _) = common::pqkeep(&args, "x\n", dir.path());
    assert_eq!(code, 1, "leerer Name / empty name");
    let args = ["age", "keygen", "--algorithm", "rsa", "--name", "x"];
    let (code, _, _) = common::pqkeep(&args, "", dir.path());
    assert_eq!(code, 2);
}
