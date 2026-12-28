//! The seeds of the fuzz targets are still accepted (#153). A refused seed would leave the fuzzer in front of the
//! first check, for example the fingerprint of the public key, without anyone noticing.

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::Path;

use pqkeep_cli::crypto::KeyAlgorithm;
use pqkeep_cli::envelope::KeyFile;
use pqkeep_cli::openpgp::dearmor;
use pqkeep_cli::openpgp::pgp_filter::{Kind, check, check_message_prefix};

/// Name and content of all seeds of a target.
fn seeds(target: &str) -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/seeds")
        .join(target);
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            (name, fs::read_to_string(path).unwrap())
        })
        .collect()
}

#[test]
fn key_file_seeds_are_valid_for_every_algorithm() {
    let mut algorithms: Vec<_> = seeds("keyfile_parse")
        .iter()
        .map(|(name, text)| {
            let file = KeyFile::from_json(text, &pqkeep_cli::KEY_ALGORITHMS);
            assert!(file.is_ok(), "{name}: {:?}", file.err());
            file.unwrap().algorithm().id()
        })
        .collect();
    algorithms.sort_unstable();
    let mut known = pqkeep_cli::KEY_ALGORITHMS.map(KeyAlgorithm::id);
    known.sort_unstable();
    assert_eq!(algorithms, known);
}

#[test]
fn openpgp_seeds_pass_the_filter_only_as_their_own_kind() {
    let seeds = seeds("pgp_filter");
    for (prefix, kind) in [
        ("cert-", Kind::Certificate),
        ("message-", Kind::Message),
        ("signature-", Kind::Signature),
    ] {
        for maker in ["pqkeep", "sq"] {
            let name = format!("{prefix}{maker}.asc");
            assert!(seeds.iter().any(|s| s.0 == name), "{name} is missing");
        }
        for (name, text) in &seeds {
            let data = dearmor(text.as_bytes()).unwrap();
            let own = name.starts_with(prefix);
            assert_eq!(check(&data, kind).is_ok(), own, "{name} as {kind:?}");
            if kind == Kind::Message {
                let start = check_message_prefix(&data, data.len() as u64);
                assert_eq!(start.is_ok(), own, "{name} as start of a message");
            }
        }
    }
}
