//! DE: U02 – Sandbox-Freigaben mit Faktordatei: genau diese eine Datei kommt lesend hinzu, sonst
//! nichts; `pqkeep factor` darf nur in den Zielordner schreiben.
//! EN: U02 – sandbox permissions with a factor file: exactly this one file is added read-only,
//! nothing else; `pqkeep factor` may only write to the target directory.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use pqkeep::hardening::sandbox::CliAccess;
use pqkeep::security::Lang;

use super::for_command;
use crate::cli::args::build;

fn access(argv: &[&str]) -> Option<CliAccess> {
    let m = build(Lang::En).try_get_matches_from(argv).unwrap();
    let (name, sub) = m.subcommand().unwrap();
    for_command(name, sub, Lang::En).ok().flatten()
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// DE: Ordner mit Quelle, Schlüssel- und Faktordatei. EN: Directory with source, key and factor file.
fn setup() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let file = |name: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, b"x").unwrap();
        path
    };
    let (source, key, factor) = (file("a.txt"), file("k.json"), file("f.factor"));
    (dir, source, key, factor)
}

#[test]
fn age_file_access_is_limited_to_named_paths() {
    let (dir, source, key, _) = setup();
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
    let (dir, source, key, factor) = setup();
    let target = dir.path().join("output.age");
    let (s, k, f, o) = (text(&source), text(&key), text(&factor), text(&target));
    let with = access(&[
        "pqkeep",
        "age",
        "decrypt",
        s,
        "-k",
        k,
        "-o",
        o,
        "--factor-file",
        f,
    ])
    .unwrap();
    assert_eq!(with.read, [factor.clone(), source.clone(), key.clone()]);
    let generated = access(&["pqkeep", "age", "keygen", "-n", "a", "-o", o]).unwrap();
    assert_eq!(generated.read, [] as [std::path::PathBuf; 0]);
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
fn u02_factor_file_adds_exactly_one_read_permission() {
    let (dir, source, key, factor) = setup();
    let (s, k, f) = (text(&source), text(&key), text(&factor));
    let plain = access(&["pqkeep", "encrypt", s]).unwrap();
    let with = access(&["pqkeep", "encrypt", s, "--factor-file", f]).unwrap();
    assert_eq!(plain.read, std::slice::from_ref(&source));
    assert_eq!(with.read, [factor.clone(), source.clone()]);
    assert_eq!(with.write_dirs, plain.write_dirs);
    assert_eq!(with.write_dirs, [dir.path().to_path_buf()]);

    let with = access(&["pqkeep", "decrypt", s, "-k", k, "--factor-file", f]).unwrap();
    assert_eq!(with.read, [factor.clone(), source.clone(), key.clone()]);
    let with = access(&["pqkeep", "sign", s, "-k", k, "--factor-file", f]).unwrap();
    assert_eq!(with.read, [factor.clone(), source, key]);

    let out = dir.path().join("neu.key.json");
    let argv = ["pqkeep", "generate", "-n", "A", "-o", text(&out)];
    let plain = access(&argv).unwrap();
    let with = access(&[&argv[..], &["--factor-file", f]].concat()).unwrap();
    assert_eq!(plain.read, [] as [PathBuf; 0]);
    assert_eq!(with.read, [factor]);
    assert_eq!(with.write_dirs, plain.write_dirs);
}

/// DE: U01 (#47): Jede `--to`-Datei kommt einzeln lesend hinzu, sonst nichts; fehlt eine, wird
/// das vor der Sandbox gemeldet.
/// EN: U01 (#47): each `--to` file is added read-only on its own, nothing else; a missing one is
/// reported before the sandbox.
#[test]
fn u01_each_recipient_file_adds_one_read_permission() {
    let (dir, source, key, factor) = setup();
    let other = dir.path().join("b.pub.json");
    std::fs::write(&other, b"x").unwrap();
    let (s, k, b, f) = (text(&source), text(&key), text(&other), text(&factor));
    let two = access(&["pqkeep", "encrypt", s, "--to", k, "--to", b]).unwrap();
    assert_eq!(two.read, [source.clone(), key.clone(), other.clone()]);
    assert_eq!(two.write_dirs, [dir.path().to_path_buf()]);
    let argv = [
        "pqkeep",
        "encrypt",
        s,
        "--to",
        k,
        "--to",
        b,
        "--with-passphrase",
        "--factor-file",
        f,
    ];
    let with = access(&argv).unwrap();
    assert_eq!(
        with.read,
        [factor.clone(), source.clone(), key.clone(), other.clone()]
    );
    let missing = dir.path().join("fehlt.pub.json");
    assert!(access(&["pqkeep", "encrypt", s, "--to", k, "--to", text(&missing)]).is_none());
}

/// DE: #86: `check` liest Quellen, Schlüssel und Faktordatei – und darf nirgends schreiben.
/// EN: #86: `check` reads sources, key and factor file – and may write nowhere.
#[test]
fn check_reads_only() {
    let (_dir, source, key, factor) = setup();
    let (s, k, f) = (text(&source), text(&key), text(&factor));
    let argv = ["pqkeep", "check", s, "-k", k, "--factor-file", f];
    let allowed = access(&argv).unwrap();
    assert_eq!(allowed.read, [factor.clone(), source.clone(), key.clone()]);
    assert_eq!(allowed.write_dirs, [] as [PathBuf; 0]);
    // DE: Fehlende Quelle bricht nicht ab (Meldung je Datei), fehlender Schlüssel schon.
    // EN: A missing source does not abort (per-file message), a missing key does.
    let missing = source.with_file_name("fehlt.pqkf");
    let argv = ["pqkeep", "check", s, text(&missing), "-k", k];
    assert_eq!(access(&argv).unwrap().read, [source.clone(), key.clone()]);
    assert!(access(&["pqkeep", "check", s, "-k", text(&missing)]).is_none());
}

#[test]
fn u02_factor_command_writes_only_into_the_target_directory() {
    let (dir, ..) = setup();
    let out = dir.path().join("neu.factor");
    let access = access(&["pqkeep", "factor", "--out", text(&out)]).unwrap();
    assert_eq!(access.read, [] as [PathBuf; 0]);
    assert_eq!(access.write_dirs, [dir.path().to_path_buf()]);
}

#[test]
fn u02_missing_factor_file_is_reported_before_the_sandbox() {
    let (dir, source, ..) = setup();
    let missing = dir.path().join("fehlt.factor");
    let argv = [
        "pqkeep",
        "encrypt",
        text(&source),
        "--factor-file",
        text(&missing),
    ];
    assert!(access(&argv).is_none());
}

/// DE: LIST-009: Nur exakt Quelle/Schlüssel/Faktor lesbar, kein Schreibordner.
/// EN: LIST-009: Read only the exact source/key/factor, no writable directory.
#[test]
fn list_reads_only_named_access_files() {
    let (_dir, source, key, factor) = setup();
    let allowed = access(&[
        "pqkeep",
        "list",
        text(&source),
        "--key",
        text(&key),
        "--factor-file",
        text(&factor),
    ])
    .unwrap();
    assert_eq!(allowed.read, [factor, source, key]);
    assert_eq!(allowed.write_dirs, [] as [PathBuf; 0]);
}

#[test]
fn pgp_commands_read_only_their_named_files() {
    let (dir, source, key, factor) = setup();
    let cert = dir.path().join("a.txt");
    let (s, k, f, c) = (text(&source), text(&key), text(&factor), text(&cert));
    let target = dir.path().join("out");
    let out = text(&target);
    let enc = access(&["pqkeep", "pgp", "encrypt", s, "-r", c, "-r", k, "-o", out]).unwrap();
    assert_eq!(enc.read, [source.clone(), cert.clone(), key.clone()]);
    assert_eq!(enc.write_dirs, [dir.path().to_path_buf()]);
    let dec = access(&[
        "pqkeep",
        "pgp",
        "decrypt",
        s,
        "-k",
        k,
        "-o",
        out,
        "--factor-file",
        f,
    ])
    .unwrap();
    assert_eq!(dec.read, [factor, source.clone(), key.clone()]);
    let ver = access(&["pqkeep", "pgp", "verify", s, "-s", k, "-c", c]).unwrap();
    assert_eq!(ver.read, [source, key, cert]);
}
