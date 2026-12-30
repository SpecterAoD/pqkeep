//! Every command that opens a key file treats it alike (#336): the same warning, the same refusals, and a
//! new passphrase is always checked.

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use age::secrecy::ExposeSecret;
use pqkeep_cli::crypto::KeyAlgorithm;
use pqkeep_cli::envelope::{self, Overwrite};

const STDIN: &str = "--passphrase-stdin";

/// Commands that open a key file, with the kind of key they need.
const OPENING: [(KeyAlgorithm, &[&str]); 8] = [
    (
        pqkeep_cli::AGE_HYBRID,
        &[
            "age", "decrypt", "source", "-k", "key.json", "-o", "out", STDIN,
        ],
    ),
    (
        pqkeep_cli::PGP_HYBRID,
        &[
            "pgp", "decrypt", "source", "-k", "key.json", "-o", "out", STDIN,
        ],
    ),
    (
        pqkeep_cli::PGP_HYBRID,
        &[
            "pgp", "sign", "source", "-k", "key.json", "-o", "out", STDIN,
        ],
    ),
    (
        pqkeep_cli::PGP_HYBRID,
        &["pgp", "export", "-k", "key.json", "-o", "out", STDIN],
    ),
    (
        pqkeep_cli::PGP_HYBRID,
        &[
            "pgp", "revoke", "-k", "key.json", "-o", "out", "--reason", "retired", STDIN,
        ],
    ),
    (
        pqkeep_cli::AGE_HYBRID,
        &["--batch", "rekey", "key.json", "-o", "out", STDIN],
    ),
    (
        pqkeep_cli::AGE_HYBRID,
        &["age", "recipient", "key.json", STDIN],
    ),
    (pqkeep_cli::AGE_HYBRID, &["inspect", "key.json"]),
];

/// Directory with `key.json` and `source`; returns the matching standard input as well.
fn setup(algorithm: KeyAlgorithm, args: &[&str]) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let (key, pass) = common::key_file(algorithm);
    envelope::save(&key, &dir.path().join("key.json"), Overwrite::No).unwrap();
    std::fs::write(dir.path().join("source"), b"x").unwrap();
    let lines = if args.contains(&"rekey") { 3 } else { 1 };
    let input = format!("{}\n", pass.as_ref().expose_str()).repeat(lines);
    (dir, input)
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn every_command_warns_about_a_key_file_others_can_read() {
    for (algorithm, args) in OPENING {
        let (dir, input) = setup(algorithm, args);
        let key = dir.path().join("key.json");
        for (mode, expected) in [(0o600, false), (0o644, true)] {
            set_mode(&key, mode);
            let (_, _, err) = common::pqkeep(args, &input, dir.path());
            let warned = err.contains("Warning: file is readable by others (mode 644)");
            assert_eq!(warned, expected, "{args:?} {mode:o}: {err}");
            let _ = std::fs::remove_file(dir.path().join("out"));
        }
    }
}

#[test]
fn every_command_refuses_a_key_file_it_does_not_fully_understand() {
    let json: (KeyAlgorithm, &[&str]) =
        (pqkeep_cli::AGE_HYBRID, &["inspect", "key.json", "--json"]);
    for (algorithm, args) in OPENING.into_iter().chain([json]) {
        let (dir, input) = setup(algorithm, args);
        let path = dir.path().join("key.json");
        let good: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let mut version = good.clone();
        version["format_version"] = serde_json::json!(2);
        let mut field = good.clone();
        field["factor"] = serde_json::json!({ "id": "00" });
        let mut weak = good;
        weak["kdf"]["memory_kib"] = serde_json::json!(1024);
        for (changed, message) in [
            (version, "unsupported version or algorithm of the key file"),
            (field, "not a key file that this version of PQKeep can read"),
            (weak, "KDF parameters not permitted"),
        ] {
            let text = changed.to_string();
            std::fs::write(&path, &text).unwrap();
            let (code, out, err) = common::pqkeep(args, &input, dir.path());
            assert_eq!(code, 1, "{args:?}: {err}");
            assert!((out + &err).contains(message), "{args:?}: {err}");
            assert!(!dir.path().join("out").exists(), "{args:?}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        }
    }
}

#[test]
fn every_command_that_creates_a_key_file_checks_the_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let identity = dir.path().join("identity");
    let plain = age::pq::Identity::generate().to_string();
    std::fs::write(&identity, plain.expose_secret()).unwrap();
    set_mode(&identity, 0o600);
    let commands: [&[&str]; 3] = [
        &["age", "keygen"],
        &["age", "import", "--identity", "identity"],
        &["pgp", "keygen"],
    ];
    let good = format!("{}\n", common::random_passphrase().as_ref().expose_str());
    for command in commands {
        let mut args = command.to_vec();
        args.extend(["-n", "T <t@example.org>", "-o", "new.json", STDIN]);
        // test-secret: check-input: weak on purpose, must be refused
        let (code, _, err) = common::pqkeep(&args, "password123\n", dir.path());
        assert_eq!(code, 4, "{args:?}: {err}");
        assert!(!dir.path().join("new.json").exists(), "{args:?}");
        // Control: only the passphrase was wrong.
        let (code, _, err) = common::pqkeep(&args, &good, dir.path());
        assert_eq!(code, 0, "{args:?}: {err}");
        std::fs::remove_file(dir.path().join("new.json")).unwrap();
    }
}

/// Without the passphrase nobody can tell whether the public key belongs to the private one. Printing it
/// anyway would hand out the recipient of whoever changed the file.
#[test]
fn a_replaced_public_key_is_never_printed_as_recipient() {
    use base64ct::{Base64, Encoding};
    use sha3::{Digest, Sha3_256};

    let args = ["age", "recipient", "key.json", STDIN];
    let (dir, input) = setup(pqkeep_cli::AGE_HYBRID, &args);
    let path = dir.path().join("key.json");
    let (code, out, err) = common::pqkeep(&args, &input, dir.path());
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("age1pq1"), "{out}");

    let (_, other) = pqkeep_cli::age::age_key::generate().unwrap();
    let mut file: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    file["public_key"] = Base64::encode_string(&other).into();
    file["key_id"] = hex::encode(Sha3_256::digest(&other)).into();
    std::fs::write(&path, file.to_string()).unwrap();
    let batch = ["--batch", "age", "recipient", "key.json"];
    for (args, expected) in [(&args[..], 3), (&batch[..], 2)] {
        let (code, out, err) = common::pqkeep(args, &input, dir.path());
        assert_eq!(code, expected, "{args:?}: {err}");
        assert!(!out.contains("age1pq1"), "{args:?}: {out}");
    }
}

/// `inspect` loads the file like every other command, but needs no key derivation.
#[test]
fn every_single_permission_for_others_is_reported() {
    let args = ["inspect", "key.json"];
    let (dir, input) = setup(pqkeep_cli::AGE_HYBRID, &args);
    for bit in [0, 0o040, 0o020, 0o010, 0o004, 0o002, 0o001] {
        let mode = 0o600 | bit;
        set_mode(&dir.path().join("key.json"), mode);
        let (code, _, err) = common::pqkeep(&args, &input, dir.path());
        assert_eq!(code, 0, "{mode:o}: {err}");
        assert_eq!(
            err.contains(&format!("(mode {mode:o})")),
            bit != 0,
            "{mode:o}: {err}"
        );
    }
}
