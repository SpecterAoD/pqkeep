//! Sandbox permissions per command: only the named files are readable, only the target directory
//! is writable.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use pqkeep::hardening::sandbox::CliAccess;
use pqkeep::security::Lang;

use super::for_command;
use crate::cli::args::build;

fn access(argv: &[&str]) -> Option<CliAccess> {
    let m = build(Lang::En).try_get_matches_from(argv).unwrap();
    let (name, sub) = m.subcommand().unwrap();
    for_command(name, sub, Lang::En).ok()
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// Directory with source and key file.
fn setup() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let file = |name: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, b"x").unwrap();
        path
    };
    let (source, key) = (file("a.txt"), file("k.json"));
    (dir, source, key)
}

#[test]
fn age_file_access_is_limited_to_named_paths() {
    let (dir, source, key) = setup();
    let target = dir.path().join("output.age");
    let encrypted = access(&[
        "pqkeep",
        "age",
        "encrypt",
        text(&source),
        "--recipient",
        "age1example",
        "--out",
        text(&target),
    ])
    .unwrap();
    assert_eq!(encrypted.read, std::slice::from_ref(&source));
    assert_eq!(encrypted.write_dirs, [dir.path().to_path_buf()]);
    let decrypted = access(&[
        "pqkeep",
        "age",
        "decrypt",
        text(&source),
        "--key",
        text(&key),
        "--out",
        text(&target),
    ])
    .unwrap();
    assert_eq!(decrypted.read, [source.clone(), key.clone()]);
    assert_eq!(decrypted.write_dirs, [dir.path().to_path_buf()]);
}

#[test]
fn age_key_subcommands_read_only_their_files() {
    let (dir, _, key) = setup();
    let target = dir.path().join("output.age");
    let (k, o) = (text(&key), text(&target));
    let generated = access(&["pqkeep", "age", "keygen", "-n", "a", "-o", o]).unwrap();
    assert_eq!(generated.read, [] as [PathBuf; 0]);
    assert_eq!(generated.write_dirs, [dir.path().to_path_buf()]);
    let imported = access(&[
        "pqkeep",
        "age",
        "import",
        "--identity",
        k,
        "-n",
        "a",
        "-o",
        o,
    ])
    .unwrap();
    assert_eq!(imported.read, [key]);
}

#[test]
fn inspect_reads_one_file_and_writes_nowhere() {
    let (_dir, _, key) = setup();
    let allowed = access(&["pqkeep", "inspect", text(&key)]).unwrap();
    assert_eq!(allowed.read, [key]);
    assert_eq!(allowed.write_dirs, [] as [PathBuf; 0]);
}

/// A missing file is reported before the sandbox starts.
#[test]
fn missing_files_are_reported_before_the_sandbox() {
    let (dir, source, key) = setup();
    let missing = dir.path().join("missing");
    let target = dir.path().join("out");
    let (s, k, x, o) = (text(&source), text(&key), text(&missing), text(&target));
    for family in ["age", "pgp"] {
        let decrypt =
            |from, with| access(&["pqkeep", family, "decrypt", from, "-k", with, "-o", o]);
        assert!(decrypt(s, k).is_some(), "control");
        assert!(decrypt(x, k).is_none());
        assert!(decrypt(s, x).is_none());
    }
    assert!(access(&["pqkeep", "inspect", x]).is_none());
}

#[test]
fn pgp_commands_read_only_their_named_files() {
    let (dir, source, key) = setup();
    let cert = dir.path().join("a.txt");
    let (s, k, c) = (text(&source), text(&key), text(&cert));
    let target = dir.path().join("out");
    let out = text(&target);
    let enc = access(&["pqkeep", "pgp", "encrypt", s, "-r", c, "-r", k, "-o", out]).unwrap();
    assert_eq!(enc.read, [source.clone(), cert.clone(), key.clone()]);
    assert_eq!(enc.write_dirs, [dir.path().to_path_buf()]);
    let dec = access(&["pqkeep", "pgp", "decrypt", s, "-k", k, "-o", out]).unwrap();
    assert_eq!(dec.read, [source.clone(), key.clone()]);
    let ver = access(&["pqkeep", "pgp", "verify", s, "-s", k, "-c", c]).unwrap();
    assert_eq!(ver.read, [source, key, cert]);
}
