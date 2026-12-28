//! CLI key commands: keygen → inspect → recipient/certificate → unlock; exit codes for weak
//! passphrase, existing target, missing file; overwriting only with --force --yes. Passphrases come
//! via stdin (never as an argument).

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use pqkeep_cli::age::age_key;
use pqkeep_cli::envelope;
use pqkeep_cli::passphrase::Passphrase;

fn new_pass() -> String {
    common::random_passphrase().as_ref().expose_str().to_owned()
}

/// Generates the age key `max.key.json` via the CLI.
fn generate_max(dir: &std::path::Path, pass: &str) -> (String, String) {
    let mut args = vec!["age", "keygen", "--name", "Max Muster"];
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
    assert!(out.contains("Key saved") && out.contains("AGE-MLKEM768X25519"));
    assert!(err.contains("not encrypted"));
    let (key, _) = envelope::load(
        &dir.path().join("max.key.json"),
        &pqkeep_cli::KEY_ALGORITHMS,
    )
    .unwrap();
    let unlocked = key.unlock(&Passphrase::new(&pass).unwrap()).unwrap();
    assert_eq!(unlocked.public_key, key.public_key());
}

#[test]
fn inspect_shows_metadata_not_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let pass = new_pass();
    generate_max(dir.path(), &pass);
    let (code, out, _) = common::pqkeep(&["inspect", "max.key.json"], "", dir.path());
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
    assert!(!out.contains(&pass), "never print passphrase");
}

/// A name can hold characters that reorder or hide text; the terminal must not get them (pentest 8).
#[test]
fn hidden_characters_in_names_and_paths_are_escaped() {
    let dir = tempfile::tempdir().unwrap();
    let (name, file) = ("a\u{202e}b\u{200b}ä", "k\u{202e}\u{9b}.json");
    let mut args = vec!["age", "keygen", "--name", name, "--company", name];
    args.extend(["--out", file, "--passphrase-stdin"]);
    let (code, out, err) = common::pqkeep(&args, &format!("{}\n", new_pass()), dir.path());
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("k\\u{202e}\\u{9b}.json"), "{out:?}");
    let (code, text, _) = common::pqkeep(&["inspect", file], "", dir.path());
    assert_eq!(code, 0);
    assert_eq!(text.matches("a\\u{202e}b\\u{200b}ä").count(), 2, "{text:?}");
    let (code, json, _) = common::pqkeep(&["inspect", file, "--json"], "", dir.path());
    assert_eq!(code, 0);
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["metadata"]["name"], name, "the value stays exact");
    assert_eq!(value["file"], file);
    for shown in [out, text, json] {
        assert!(
            !shown.contains(['\u{202e}', '\u{200b}', '\u{9b}']),
            "{shown:?}"
        );
    }
}

#[test]
fn age_recipient_matches_the_key_file() {
    let dir = tempfile::tempdir().unwrap();
    let pass = new_pass();
    generate_max(dir.path(), &pass);
    let (key, _) = envelope::load(
        &dir.path().join("max.key.json"),
        &pqkeep_cli::KEY_ALGORITHMS,
    )
    .unwrap();
    let expected = age_key::recipient(key.public_key()).unwrap();
    let args = ["age", "recipient", "max.key.json", "--passphrase-stdin"];
    let (code, out, err) = common::pqkeep(&args, &format!("{pass}\n"), dir.path());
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
    assert!(pqkeep_cli::openpgp::load_certificate(&dir.path().join("max.asc")).is_ok());
}

#[test]
fn weak_passphrase_exit_4_and_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let args = [
        "age",
        "keygen",
        "--name",
        "x",
        "--out",
        "k.json",
        "--passphrase-stdin",
    ];
    // test-secret: check-input: weak on purpose, must be refused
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
    assert!(err.contains("already exists"));
    assert_eq!(std::fs::read(dir.path().join("k.json")).unwrap(), b"alt");

    // --force without TTY/--yes refused.
    let mut forced = base.to_vec();
    forced.push("--force");
    let (code, _, _) = common::pqkeep(&forced, &pass, dir.path());
    assert_eq!(code, 2);
    forced.push("--yes");
    let (code, _, err) = common::pqkeep(&forced, &pass, dir.path());
    assert_eq!(code, 0, "{err}");
    assert!(envelope::load(&dir.path().join("k.json"), &pqkeep_cli::KEY_ALGORITHMS).is_ok());
}

#[test]
fn missing_and_invalid_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let (code, _, err) = common::pqkeep(&["inspect", "fehlt.json"], "", dir.path());
    assert_eq!(code, 1);
    assert!(err.contains("not found"));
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
    let (code, _, _) = common::pqkeep(&args, &format!("{}\n", new_pass()), dir.path());
    assert_eq!(code, 1, "empty name");
    let args = ["age", "keygen", "--algorithm", "rsa", "--name", "x"];
    let (code, _, _) = common::pqkeep(&args, "", dir.path());
    assert_eq!(code, 2);
}
