//! Tests of error messages: non-empty, distinct, without input data.

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pqkeep_cli::Error;

fn all_variants() -> Vec<Error> {
    vec![
        Error::InvalidInput { field: "name" },
        Error::Crypto,
        Error::Decrypt,
        Error::KdfParams,
        Error::Rng,
        Error::Unsupported,
        Error::InvalidSignature,
        Error::AllocatorMissing,
        Error::Io(std::io::ErrorKind::NotFound),
    ]
}

#[test]
fn messages_are_non_empty_and_distinct() {
    let mut texts: Vec<_> = all_variants().iter().map(ToString::to_string).collect();
    assert!(texts.iter().all(|text| !text.trim().is_empty()));
    texts.sort();
    texts.dedup();
    assert_eq!(texts.len(), all_variants().len());
}

#[test]
fn invalid_input_shows_field_name_only() {
    let msg = Error::InvalidInput {
        field: "passphrase",
    }
    .to_string();
    assert!(msg.contains("passphrase"));
}

#[test]
fn io_error_does_not_leak_path() {
    // The path is generated at runtime and must not appear in the message.
    let dir = std::env::temp_dir().join(format!("pqkeep-missing-{}", std::process::id()));
    let io_err = std::fs::read(&dir).unwrap_err();
    let msg = Error::from(io_err).to_string();
    let dir_str = dir.to_string_lossy();
    assert!(!msg.contains(dir_str.as_ref()), "path in message");
    assert!(!msg.contains("pqkeep-missing"));
}

#[test]
fn io_conversion_keeps_kind() {
    let err = Error::from(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
    assert_eq!(err, Error::Io(std::io::ErrorKind::PermissionDenied));
}
