//! Fixed key files of format version 1, built by `kat/keyfile_v1.py` without any Rust code. A round trip alone
//! would not notice a wrong format, because writing and reading make the same mistake.

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use pqkeep_container::Error;
use pqkeep_container::envelope::KeyFile;
use pqkeep_container::passphrase::Passphrase;
use pqkeep_container::test_support::fixture::KEY;
use serde_json::Value;

fn vectors(kind: &str) -> Vec<Value> {
    let all: Value = serde_json::from_str(include_str!("kat/keyfile_v1.json")).unwrap();
    let cases = all[kind].as_array().unwrap().clone();
    assert!(!cases.is_empty(), "{kind}");
    cases
}

fn parse(case: &Value) -> Result<KeyFile, Error> {
    KeyFile::from_json(&case["file"].to_string(), &[KEY])
}

fn phrase(case: &Value) -> Passphrase {
    Passphrase::new(case["phrase"].as_str().unwrap()).unwrap()
}

/// The protected content of all vectors.
fn content() -> Vec<u8> {
    (0..32u8)
        .map(|i| i.wrapping_mul(29).wrapping_add(3))
        .collect()
}

#[test]
fn valid_files_open_with_the_expected_content() {
    for case in vectors("valid") {
        let file = parse(&case).unwrap();
        let key = file.unlock(&phrase(&case)).unwrap();
        assert!(key.secret().expose() == content(), "{}", case["name"]);
        // Writing keeps every field.
        let written: Value = serde_json::from_str(&file.to_json().unwrap()).unwrap();
        assert_eq!(written, case["file"], "{}", case["name"]);
    }
}

#[test]
fn files_protected_differently_do_not_open() {
    for case in vectors("undecryptable") {
        let result = parse(&case).unwrap().unlock(&phrase(&case));
        assert_eq!(result.err(), Some(Error::Decrypt), "{}", case["name"]);
    }
}

#[test]
fn other_format_versions_are_refused() {
    for case in vectors("unsupported") {
        assert_eq!(
            parse(&case).err(),
            Some(Error::Unsupported),
            "{}",
            case["name"]
        );
    }
}
