//! #397: a named pipe instead of a file is refused instead of waiting forever; a link to a key file
//! stays allowed.
#![allow(clippy::unwrap_used)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use pqkeep::crypto::age_key;
use pqkeep::envelope::{self, Overwrite};
use pqkeep::{Error, Result, age, openpgp};

/// Result within 20 s, otherwise the call blocks and the test fails.
fn soon<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(f()));
    rx.recv_timeout(Duration::from_secs(20)).unwrap()
}

fn fifo(dir: &Path) -> PathBuf {
    let path = dir.join("pipe");
    let status = std::process::Command::new("mkfifo").arg(&path).status();
    assert!(status.unwrap().success());
    path
}

fn refused(field: &'static str) -> Result<()> {
    Err(Error::InvalidInput { field })
}

#[test]
fn a_key_file_may_be_a_link_but_not_a_fifo() {
    let dir = tempfile::tempdir().unwrap();
    let pipe = fifo(dir.path());
    assert_eq!(
        soon(move || envelope::load(&pipe, &pqkeep::KEY_ALGORITHMS).map(drop)),
        refused("source")
    );
    // Positive control: a real key file behind a link stays readable.
    let (key, link) = (dir.path().join("key"), dir.path().join("link"));
    let (file, _) = common::key_file(pqkeep::AGE_HYBRID);
    envelope::save(&file, &key, Overwrite::No).unwrap();
    std::os::unix::fs::symlink(&key, &link).unwrap();
    assert_eq!(
        envelope::load(&link, &pqkeep::KEY_ALGORITHMS)
            .unwrap()
            .0
            .key_id(),
        file.key_id()
    );
}

#[test]
fn age_refuses_a_fifo() {
    let dir = tempfile::tempdir().unwrap();
    let (pipe, out) = (fifo(dir.path()), dir.path().join("out"));
    let (file, pass) = common::key_file(pqkeep::AGE_HYBRID);
    let recipient = age_key::recipient(file.public_key()).unwrap();
    let (source, target) = (pipe.clone(), out.clone());
    assert_eq!(
        soon(move || age::age_encrypt_file(&source, &target, &[&recipient])),
        refused("source_changed")
    );
    let key = file.unlock(pass.as_ref()).unwrap();
    let target = out.clone();
    assert_eq!(
        soon(move || age::age_decrypt_file(&pipe, &target, &key)),
        refused("source_changed")
    );
    assert!(!out.exists());
}

#[test]
fn openpgp_refuses_a_fifo() {
    let dir = tempfile::tempdir().unwrap();
    let (pipe, out) = (fifo(dir.path()), dir.path().join("out"));
    let (file, pass) = common::key_file(pqkeep::PGP_HYBRID);
    let created = openpgp::created_secs(file.created_utc()).unwrap();
    let key = file.unlock(pass.as_ref()).unwrap();
    let target = out.clone();
    let results = soon(move || {
        [
            openpgp::pgp_decrypt_file(&pipe, &target, &key, created),
            openpgp::pgp_sign_file(&pipe, &target, &key, created),
        ]
    });
    assert_eq!(
        results,
        [refused("source_changed"), refused("source_changed")]
    );
    assert!(!out.exists());
}

#[test]
fn cli_inspect_refuses_a_fifo_with_a_clear_message() {
    let dir = tempfile::tempdir().unwrap();
    fifo(dir.path());
    for args in [
        vec!["inspect", "pipe", "--lang", "en"],
        vec!["inspect", "pipe", "--json", "--lang", "en"],
    ] {
        let cwd = dir.path().to_path_buf();
        let (code, out, err) = soon(move || common::pqkeep(&args, "", &cwd));
        assert_ne!(code, 0);
        let text = format!("{out}{err}");
        assert!(text.contains("not a regular file"), "{text}");
    }
}
