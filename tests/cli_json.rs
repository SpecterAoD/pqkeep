//! `--json` (#85) for `inspect`: exactly one JSON object on stdout with schema `pqkeep-json/1`,
//! `exit_code` equal to the real exit code, valid JSON even on errors, no secrets, help in both
//! languages with all exit codes.

// DE: Tests dürfen unwrap/expect nutzen (auch in Hilfsfunktionen); Produktionscode nicht.
// EN: Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::path::Path;

use pqkeep::crypto::KeyAlgorithm;
use pqkeep::envelope::{self, Overwrite};
use serde_json::Value;

/// DE: Führt pqkeep aus und liest stdout als JSON; prüft Hülle und Exit-Code.
/// EN: Runs pqkeep and parses stdout as JSON; checks envelope and exit code.
fn json(dir: &Path, args: &[&str], stdin: &str) -> (i32, Value, String) {
    let mut full = vec!["--lang", "en"];
    full.extend_from_slice(args);
    full.push("--json");
    let (code, out, err) = common::pqkeep(&full, stdin, dir);
    let value: Value = serde_json::from_str(&out).expect(&out);
    assert_eq!(out.trim().lines().count(), 1, "{out}");
    assert_eq!(value["schema"], "pqkeep-json/1");
    assert_eq!(value["exit_code"], code, "{value}");
    assert_eq!(value["ok"], code == 0);
    (code, value, err)
}

#[test]
fn inspect_reports_both_key_kinds_and_errors() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    for algorithm in [KeyAlgorithm::AgeHybrid, KeyAlgorithm::PgpHybrid] {
        let (file, pass) = common::key_file(algorithm);
        let name = format!("{}.key.json", algorithm.id());
        envelope::save(&file, &d.join(&name), Overwrite::No).unwrap();
        let (code, v, _) = json(d, &["inspect", &name], "");
        assert_eq!(code, 0);
        assert_eq!(v["type"], "key_file");
        assert_eq!(v["algorithm"], algorithm.id());
        assert_eq!(v["metadata"]["name"], "Test User");
        assert!(v["kdf"]["memory_kib"].as_u64().unwrap() > 0);
        assert!(v.get("secret").is_none() && !v.to_string().contains("seed"));
        assert!(!v.to_string().contains(pass.as_ref().expose_str()));
    }
    let (code, v, _) = json(d, &["inspect", "missing.key.json"], "");
    assert_eq!(code, 1);
    assert_eq!(v["error"]["code"], 1);
    std::fs::write(d.join("broken.key.json"), b"nope").unwrap();
    let (code, v, _) = json(d, &["inspect", "broken.key.json"], "");
    assert_eq!(code, 1);
    assert_eq!(v["error"]["kind"], "error");
}

#[test]
fn help_lists_json_and_all_exit_codes() {
    let dir = tempfile::tempdir().unwrap();
    for (lang, words) in [
        (
            "de",
            [
                "--json",
                "pqkeep-json/1",
                "7  Signatur ungültig",
                "6  reserviert",
            ],
        ),
        (
            "en",
            [
                "--json",
                "pqkeep-json/1",
                "7  invalid signature",
                "6  reserved",
            ],
        ),
    ] {
        let (_, out, _) = common::pqkeep(&["--lang", lang, "inspect", "--help"], "", dir.path());
        for word in words {
            assert!(out.contains(word), "{word}: {out}");
        }
    }
    // Commands without `--json`: usage error.
    let (code, ..) = common::pqkeep(&["age", "keygen", "--json"], "", dir.path());
    assert_eq!(code, 2);
}
