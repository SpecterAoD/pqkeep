//! `pgp keygen --level` (#501): level 5 only if chosen, other values are refused, and the key works in every
//! command. Contents of certificates and messages: `pqkeep-openpgp/tests/pgp_level5.rs`, `scripts/pgp_interop_sq.py`.
#![allow(clippy::unwrap_used)]

mod common;

use pqkeep_cli::envelope;
use pqkeep_cli::{PGP_HYBRID, PGP_HYBRID_LEVEL5};

#[test]
fn level_5_is_an_explicit_choice_and_works_in_every_command() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    let pass = common::random_passphrase();
    let once = format!("{}\n", pass.as_ref().expose_str());
    let twice = once.repeat(2);
    let run = |args: &str, input: &str| {
        let args: Vec<&str> = ["pgp"].into_iter().chain(args.split(' ')).collect();
        common::pqkeep(&args, input, dir.path())
    };
    let keygen = "keygen -n Test --passphrase-stdin -o";

    for level in ["4", "0", "55", "five"] {
        let (code, _, err) = run(&format!("{keygen} no.json --level {level}"), &twice);
        assert_eq!(code, 2, "{level}: {err}");
        assert!(!path("no.json").exists(), "{level}");
    }
    for (file, option, algorithm) in [
        ("default.json", "", PGP_HYBRID),
        ("three.json", " --level 3", PGP_HYBRID),
        ("five.json", " --level 5", PGP_HYBRID_LEVEL5),
    ] {
        let (code, _, err) = run(&format!("{keygen} {file}{option}"), &twice);
        assert_eq!(code, 0, "{file}: {err}");
        let text = std::fs::read_to_string(path(file)).unwrap();
        let key = envelope::KeyFile::from_json(&text, &pqkeep_cli::KEY_ALGORITHMS).unwrap();
        assert_eq!(key.algorithm(), algorithm, "{file}");
    }

    std::fs::write(path("source"), b"text").unwrap();
    for args in [
        "export -k five.json -o cert --passphrase-stdin",
        "sign source -k five.json -o sig --passphrase-stdin",
        "verify source --signature sig --cert cert",
        "encrypt source -r cert -o message --sign-with five.json --passphrase-stdin",
        "decrypt message -k five.json -o out --verify-with cert --passphrase-stdin",
    ] {
        let (code, _, err) = run(args, &once);
        assert_eq!(code, 0, "{args}: {err}");
    }
    assert_eq!(std::fs::read(path("out")).unwrap(), b"text");
    std::fs::write(path("source"), b"Text").unwrap();
    let (code, ..) = run("verify source --signature sig --cert cert", "");
    assert_ne!(code, 0);
}
