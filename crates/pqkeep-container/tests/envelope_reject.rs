//! Rejection of malformed containers (without passphrase, when parsing):
//! unknown/missing fields, magic, version, algorithm, Base64, lengths, size,
//! KDF bounds, key ID. Never a panic.

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::unnecessary_wraps)]

mod common;

use pqkeep_container::Error;
use pqkeep_container::envelope::{KeyFile, MAX_FILE_BYTES};
use pqkeep_container::test_support::fixture::KEY;
use serde_json::{Value, json};

fn valid() -> Value {
    let (file, _) = common::key_file();
    serde_json::from_str(&file.to_json().unwrap()).unwrap()
}

fn parse(v: &Value) -> Result<KeyFile, Error> {
    KeyFile::from_json(&serde_json::to_string(v).unwrap(), &[KEY])
}

fn invalid(field: &'static str) -> Option<Error> {
    Some(Error::InvalidInput { field })
}

#[test]
fn baseline_is_valid() {
    assert!(parse(&valid()).is_ok());
}

#[test]
fn unknown_and_missing_fields() {
    let mut v = valid();
    v["extra"] = json!(1);
    assert_eq!(parse(&v).err(), invalid("json"));
    let mut v = valid();
    v["kdf"]["extra"] = json!("x");
    assert_eq!(parse(&v).err(), invalid("json"));
    let mut v = valid();
    v.as_object_mut().unwrap().remove("public_key");
    assert_eq!(parse(&v).err(), invalid("json"));
    let mut v = valid();
    v["metadata"].as_object_mut().unwrap().remove("name");
    assert_eq!(parse(&v).err(), invalid("json"));
}

/// Something this version does not know, such as a second secret needed for opening, is never ignored.
#[test]
fn an_unknown_field_is_refused_on_every_level() {
    for level in ["", "metadata", "kdf", "cipher"] {
        let mut v = valid();
        let object = if level.is_empty() {
            &mut v
        } else {
            &mut v[level]
        };
        object["factor"] = json!({ "id": "00" });
        assert_eq!(parse(&v).err(), invalid("json"), "{level}");
    }
}

#[test]
fn a_file_truncated_at_any_byte_is_refused() {
    let text = common::key_file().0.to_json().unwrap();
    let complete = text.trim_end().len();
    for len in 0..complete {
        assert_eq!(
            KeyFile::from_json(&text[..len], &[KEY]).err(),
            invalid("json"),
            "{len}"
        );
    }
    assert!(KeyFile::from_json(&text[..complete], &[KEY]).is_ok());
}

#[test]
fn identifiers_and_version() {
    let cases: [(&str, &str, Value, Option<Error>); 8] = [
        ("magic", "", json!("OTHER"), invalid("magic")),
        ("format_version", "", json!(0), Some(Error::Unsupported)),
        ("format_version", "", json!(2), Some(Error::Unsupported)),
        ("format_version", "", json!(3), Some(Error::Unsupported)),
        ("algorithm", "", json!("RSA-4096"), Some(Error::Unsupported)),
        (
            "kdf",
            "algorithm",
            json!("scrypt"),
            Some(Error::Unsupported),
        ),
        ("kdf", "version", json!(16), Some(Error::Unsupported)),
        (
            "cipher",
            "algorithm",
            json!("chacha20"),
            Some(Error::Unsupported),
        ),
    ];
    for (outer, inner, value, expected) in cases {
        let mut v = valid();
        if inner.is_empty() {
            v[outer] = value;
        } else {
            v[outer][inner] = value;
        }
        assert_eq!(parse(&v).err(), expected, "{outer}.{inner}");
    }
}

#[test]
fn wrong_types_and_overflow() {
    for (key, value) in [
        ("format_version", json!("1")),
        ("format_version", json!(-1)),
        ("format_version", json!(4_294_967_296_u64)),
        ("public_key", json!(5)),
        ("metadata", json!("x")),
    ] {
        let mut v = valid();
        v[key] = value;
        assert_eq!(parse(&v).err(), invalid("json"), "{key}");
    }
}

#[test]
fn base64_must_be_strict() {
    // The salt (32 bytes) ends with "="; all cases can be shown with it.
    let v = valid();
    let salt = v["kdf"]["salt"].as_str().unwrap().to_owned();
    assert!(salt.ends_with('='));
    let mut wrong_char = salt.clone();
    wrong_char.replace_range(0..1, "-");
    for bad in [
        format!("{salt}="),
        salt.trim_end_matches('=').to_owned(),
        format!(" {salt}"),
        format!("{salt}\n"),
        wrong_char,
        "####".to_owned(),
    ] {
        let mut v = valid();
        v["kdf"]["salt"] = json!(bad);
        assert_eq!(parse(&v).err(), invalid("salt"), "{bad}");
    }
    // Non-canonical: padding bits set in the last character before "=".
    let mut v = valid();
    v["kdf"]["salt"] = json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=");
    assert_eq!(parse(&v).err(), invalid("salt"));
}

#[test]
fn wrong_binary_lengths() {
    let b64 = |n: usize| <base64ct::Base64 as base64ct::Encoding>::encode_string(&vec![1u8; n]);
    let cases = [
        ("public_key", "", b64(100), "public_key"),
        ("kdf", "salt", b64(8), "salt"),
        ("kdf", "salt", b64(100), "salt"),
        ("cipher", "nonce", b64(16), "nonce"),
        ("cipher", "ciphertext", b64(10), "ciphertext"),
        ("cipher", "ciphertext", b64(1000), "ciphertext"),
    ];
    for (outer, inner, value, field) in cases {
        let mut v = valid();
        if inner.is_empty() {
            v[outer] = json!(value);
        } else {
            v[outer][inner] = json!(value);
        }
        assert_eq!(parse(&v).err(), invalid(field), "{outer}.{inner}");
    }
}

#[test]
fn key_id_checked_without_passphrase() {
    for bad in [
        "00".repeat(32),
        "AB".repeat(32),
        "0".repeat(63),
        "zz".repeat(32),
    ] {
        let mut v = valid();
        v["key_id"] = json!(bad);
        assert_eq!(parse(&v).err(), invalid("key_id"), "{bad}");
    }
}

#[test]
fn kdf_bounds_enforced_on_read() {
    for (key, value) in [
        ("memory_kib", 1024),
        ("memory_kib", u32::MAX),
        ("iterations", 1),
        ("iterations", 100),
        ("parallelism", 0),
        ("parallelism", 64),
    ] {
        let mut v = valid();
        v["kdf"][key] = json!(value);
        assert_eq!(parse(&v).err(), Some(Error::KdfParams), "{key}={value}");
    }
}

#[test]
fn bad_timestamp_rejected() {
    for bad in [
        "2026-13-01T00:00:00Z",
        "2026-02-30T00:00:00Z",
        "2026-11-06 18:00:00",
        "",
    ] {
        let mut v = valid();
        v["created_utc"] = json!(bad);
        assert_eq!(parse(&v).err(), invalid("created_utc"), "{bad}");
    }
}

#[test]
fn size_limit_and_garbage() {
    let huge = " ".repeat(MAX_FILE_BYTES + 1);
    assert_eq!(KeyFile::from_json(&huge, &[KEY]).err(), invalid("file"));
    for garbage in [
        "",
        "{",
        "null",
        "[]",
        "\"x\"",
        "{\"magic\":1}",
        "\u{feff}{}",
    ] {
        assert_eq!(
            KeyFile::from_json(garbage, &[KEY]).err(),
            invalid("json"),
            "{garbage}"
        );
    }
}

#[test]
fn duplicate_keys_rejected() {
    let text = serde_json::to_string(&valid()).unwrap();
    let dup = text.replacen('{', "{\"magic\":\"PQKEEP-KEY\",", 1);
    assert_eq!(KeyFile::from_json(&dup, &[KEY]).err(), invalid("json"));
}
