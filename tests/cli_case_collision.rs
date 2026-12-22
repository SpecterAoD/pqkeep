//! DE: Namen, die sich nur in der Groß-/Kleinschreibung unterscheiden (#397): `encrypt` bricht vor
//! jeder Ausgabe ab; vorhandene Archive dieser Art liest nur `decrypt --case-sensitive`.
//! EN: Names differing only in case (#397): `encrypt` aborts before any output; existing archives
//! of this kind are read only by `decrypt --case-sensitive`.

// DE: Tests dürfen unwrap/expect nutzen (auch in Hilfsfunktionen); Produktionscode nicht.
// EN: Tests may use unwrap/expect (also in helpers); production code may not.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;
use std::path::Path;

use common::archive::{Key, build, dir_entry, end, file_entry};
use pqkeep::crypto::{KemAlgorithm, KeyAlgorithm};
use pqkeep::envelope::{self, Overwrite};
use pqkeep::files::Content;

fn run(dir: &Path, args: &[&str], stdin: &str) -> (i32, String, String) {
    let mut full = vec!["--lang", "en"];
    full.extend_from_slice(args);
    common::pqkeep(&full, stdin, dir)
}

/// DE: Schlüsseldatei `k.json` in `dir`; liefert Schlüssel und Eingabe für `--passphrase-stdin`.
/// EN: Key file `k.json` in `dir`; returns the key and the input for `--passphrase-stdin`.
fn key_in(dir: &Path) -> (Key, String) {
    let (file, pass) = common::key_file(KeyAlgorithm::Kem(KemAlgorithm::MlKem768));
    let unlocked = file.unlock(pass.as_ref()).unwrap();
    envelope::save(&file, &dir.join("k.json"), Overwrite::No).unwrap();
    let line = format!("{}\n", pass.as_ref().expose_str());
    (Key { file, unlocked }, line)
}

/// DE: Archiv, wie es frühere Versionen aus einem Linux-Ordner geschrieben haben.
/// EN: Archive as written by earlier versions from a Linux directory.
fn old_archive(root: &str) -> Vec<u8> {
    [
        dir_entry(root),
        file_entry(&format!("{root}/A.txt"), b"gross", true),
        file_entry(&format!("{root}/a.txt"), b"klein", true),
        end(3),
    ]
    .concat()
}

#[test]
fn encrypt_refuses_names_differing_only_in_case() {
    for (first, second) in [("A.txt", "a.txt"), ("Ä/x", "ä/y"), ("ΟΣ", "ος")] {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        for name in [first, second] {
            let path = src.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"x").unwrap();
        }
        let pass = format!("{}\n", common::random_passphrase().as_ref().expose_str());
        let (code, out, err) = run(dir.path(), &["encrypt", "--passphrase-stdin", "src"], &pass);
        assert_eq!(code, 1, "{first}: {out}{err}");
        assert!(err.contains("differ only in case"), "{first}: {err}");
        assert!(!err.contains(first), "{err}");
        assert_eq!(common::dir_names(dir.path()), ["src"], "{first}");
    }
}

#[test]
fn an_existing_archive_is_read_only_with_the_option() {
    let dir = tempfile::tempdir().unwrap();
    let (key, pass) = key_in(dir.path());
    build(
        &key,
        Content::Directory,
        &old_archive("d"),
        &dir.path().join("alt.pqkf"),
    );
    let base = ["-k", "k.json", "--passphrase-stdin", "alt.pqkf"];
    for command in ["decrypt", "check", "list"] {
        let args = [&[command][..], &base[..]].concat();
        let (code, out, err) = run(dir.path(), &args, &pass);
        assert_eq!(code, 1, "{command}: {out}{err}");
        assert!(err.contains("--case-sensitive"), "{command}: {err}");
        assert_eq!(common::dir_names(dir.path()), ["alt.pqkf", "k.json"]);
    }
    let args = [&["decrypt", "--case-sensitive"][..], &base[..]].concat();
    let (code, _, err) = run(dir.path(), &args, &pass);
    assert_eq!(code, 0, "{err}");
    let out = dir.path().join("alt/d");
    assert_eq!(fs::read(out.join("A.txt")).unwrap(), b"gross");
    assert_eq!(fs::read(out.join("a.txt")).unwrap(), b"klein");
}

/// DE: Alle Wege von `decrypt`: Originalname, mehrere Dateien, JSON.
/// EN: All paths of `decrypt`: original name, several files, JSON.
#[test]
fn every_decrypt_path_takes_the_option() {
    let cases: [(&[&str], [&str; 2]); 4] = [
        (&["--original-name", "x.pqkf"], ["d", ""]),
        (&["x.pqkf", "y.pqkf"], ["x/d", "y/e"]),
        (&["--json", "x.pqkf"], ["x/d", ""]),
        (
            &["--json", "--original-name", "x.pqkf", "y.pqkf"],
            ["d", "e"],
        ),
    ];
    for (extra, results) in cases {
        let dir = tempfile::tempdir().unwrap();
        let (key, pass) = key_in(dir.path());
        for (name, root) in [("x.pqkf", "d"), ("y.pqkf", "e")] {
            let plain = old_archive(root);
            build(&key, Content::Directory, &plain, &dir.path().join(name));
        }
        let base = ["decrypt", "-k", "k.json", "--passphrase-stdin"];
        let (code, _, _) = run(dir.path(), &[&base[..], extra].concat(), &pass);
        assert_ne!(code, 0, "{extra:?}: ohne Option / without the option");
        let args = [&base[..], &["--case-sensitive"], extra].concat();
        let (code, out, err) = run(dir.path(), &args, &pass);
        assert_eq!(code, 0, "{extra:?}: {out}{err}");
        for result in results.iter().filter(|r| !r.is_empty()) {
            let result = dir.path().join(result);
            assert_eq!(fs::read(result.join("A.txt")).unwrap(), b"gross");
            assert_eq!(fs::read(result.join("a.txt")).unwrap(), b"klein");
        }
    }
}

/// DE: Die Option lockert nur die Schreibweise: echte Doppelte und Datei/Ordner-Konflikte bleiben
/// Fehler. EN: The option only relaxes case: true duplicates and file/directory conflicts stay errors.
#[test]
fn true_conflicts_stay_refused_with_the_option() {
    let dir = tempfile::tempdir().unwrap();
    let (key, pass) = key_in(dir.path());
    let twice = [
        file_entry("a", b"1", true),
        file_entry("a", b"2", true),
        end(2),
    ];
    let below = [
        file_entry("a", b"1", true),
        file_entry("a/b", b"2", true),
        end(2),
    ];
    for plain in [twice.concat(), below.concat()] {
        let enc = dir.path().join("x.pqkf");
        build(&key, Content::Directory, &plain, &enc);
        let args = [
            "decrypt",
            "--case-sensitive",
            "-k",
            "k.json",
            "--passphrase-stdin",
            "x.pqkf",
        ];
        let (code, _, err) = run(dir.path(), &args, &pass);
        assert_eq!(code, 1, "{err}");
        assert_eq!(common::dir_names(dir.path()), ["k.json", "x.pqkf"]);
    }
}
