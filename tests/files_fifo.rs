//! DE: #397: Eine benannte Pipe statt einer Datei wird abgewiesen, statt für immer zu warten; ein
//! Link auf eine reguläre Datei bleibt erlaubt.
//! EN: #397: a named pipe instead of a file is refused instead of waiting forever; a link to a
//! regular file stays allowed.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use pqkeep::files::{self, Protection, Unlock};
use pqkeep::{Error, Result, envelope};

/// DE: Ergebnis innerhalb von 10 s, sonst blockiert der Aufruf. EN: Result within 10 s, else it blocks.
fn soon<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Option<Error> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(f().err()));
    rx.recv_timeout(Duration::from_secs(10)).unwrap()
}

fn fifo(dir: &Path) -> PathBuf {
    let path = dir.join("pipe");
    let status = std::process::Command::new("mkfifo").arg(&path).status();
    assert!(status.unwrap().success());
    path
}

const REFUSED: Option<Error> = Some(Error::InvalidInput { field: "source" });

#[test]
fn inspect_refuses_a_fifo() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (fifo(dir.path()), dir.path().join("pipe"));
    assert_eq!(soon(move || files::inspect(&a)), REFUSED);
    assert_eq!(soon(move || files::inspect_v2(&b)), REFUSED);
}

/// Key files, public key files and signature files (all read through `load` or `read_limited`).
#[test]
fn key_file_loaders_refuse_a_fifo() {
    let dir = tempfile::tempdir().unwrap();
    let path = fifo(dir.path());
    let (a, b, c) = (path.clone(), path.clone(), path);
    assert_eq!(soon(move || envelope::load(&a)), REFUSED);
    assert_eq!(soon(move || envelope::load_public(&b)), REFUSED);
    assert_eq!(soon(move || envelope::read_limited(&c)), REFUSED);
}

/// Positive control: a key file behind a link stays readable.
#[test]
fn a_link_to_a_key_file_still_works() {
    let dir = tempfile::tempdir().unwrap();
    let (key, link) = (dir.path().join("key"), dir.path().join("link"));
    std::fs::write(&key, b"text").unwrap();
    std::os::unix::fs::symlink(&key, &link).unwrap();
    assert_eq!(envelope::read_limited(&link).unwrap(), "text");
}

#[test]
fn decrypt_and_check_refuse_a_fifo() {
    let dir = tempfile::tempdir().unwrap();
    let (source, target) = (fifo(dir.path()), dir.path().join("out"));
    let (again, written) = (source.clone(), target.clone());
    let pass = common::random_passphrase();
    let other = common::random_passphrase();
    assert_eq!(
        soon(move || files::decrypt(&source, &target, &Unlock::Passphrase(pass.as_ref()))),
        REFUSED
    );
    assert_eq!(
        soon(move || files::check(&again, &Unlock::Passphrase(other.as_ref()))),
        REFUSED
    );
    assert!(!written.exists());
}

/// DE: Positivkontrolle: über einen Link lesbar. EN: Positive control: readable through a link.
#[test]
fn a_link_to_a_regular_file_still_works() {
    let dir = tempfile::tempdir().unwrap();
    let (plain, sealed) = (dir.path().join("a"), dir.path().join("a.pqkf"));
    std::fs::write(&plain, b"inhalt / content").unwrap();
    let pass = common::random_passphrase();
    let protection = Protection::Passphrase {
        passphrase: &pass,
        params: common::min_params(),
    };
    files::encrypt(&plain, &sealed, &protection).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&sealed, &link).unwrap();
    assert!(files::inspect(&link).is_ok());
    let out = dir.path().join("out");
    files::decrypt(&link, &out, &Unlock::Passphrase(pass.as_ref())).unwrap();
    assert_eq!(std::fs::read(&out).unwrap(), b"inhalt / content");
}

/// DE: `inspect` prüft vor dem Öffnen als Schlüsseldatei; Rückgabe mit klarer Meldung.
/// EN: `inspect` checks before opening as a key file; returns with a clear message.
#[test]
fn cli_inspect_refuses_a_fifo_with_a_clear_message() {
    let dir = tempfile::tempdir().unwrap();
    fifo(dir.path());
    for args in [
        vec!["inspect", "pipe", "--lang", "en"],
        vec!["inspect", "pipe", "--json", "--lang", "en"],
        vec!["export", "pipe", "--out", "public", "--lang", "en"],
    ] {
        let cwd = dir.path().to_path_buf();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || tx.send(common::pqkeep(&args, "", &cwd)));
        let (code, out, err) = rx.recv_timeout(Duration::from_secs(20)).unwrap();
        assert_ne!(code, 0);
        assert!(
            format!("{out}{err}").contains("not a regular file"),
            "{out}{err}"
        );
    }
}
