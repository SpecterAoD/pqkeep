//! Output rules of the age adapter: an existing target is never replaced, missing paths are reported
//! as such, decrypted files are readable by the owner only.
#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;

use pqkeep::Error;
use pqkeep::age::{age_decrypt_file, age_encrypt_file};
use pqkeep::crypto::{KeyAlgorithm, age_key};

#[test]
fn existing_targets_stay_and_new_ones_are_private() {
    let root = tempfile::tempdir().unwrap();
    let path = |name: &str| root.path().join(name);
    let (file, pass) = common::key_file(KeyAlgorithm::AgeHybrid);
    let recipient = age_key::recipient(file.public_key()).unwrap();
    let key = file.unlock(pass.as_ref()).unwrap();
    fs::write(path("plain"), b"content").unwrap();
    fs::write(path("taken"), b"foreign").unwrap();
    age_encrypt_file(&path("plain"), &path("sealed"), &[&recipient]).unwrap();

    let exists = Err(Error::Io(ErrorKind::AlreadyExists));
    assert_eq!(
        age_encrypt_file(&path("plain"), &path("taken"), &[&recipient]),
        exists
    );
    assert_eq!(
        age_decrypt_file(&path("sealed"), &path("taken"), &key),
        exists
    );
    assert_eq!(fs::read(path("taken")).unwrap(), b"foreign");

    age_decrypt_file(&path("sealed"), &path("restored"), &key).unwrap();
    assert_eq!(fs::read(path("restored")).unwrap(), b"content");
    let mode = fs::metadata(path("restored")).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(
        common::dir_names(root.path()),
        ["plain", "restored", "sealed", "taken"]
    );
}

#[test]
fn missing_source_and_missing_directory_are_reported() {
    let root = tempfile::tempdir().unwrap();
    let path = |name: &str| root.path().join(name);
    let (_, public) = age_key::generate().unwrap();
    let recipient = age_key::recipient(&public).unwrap();
    fs::write(path("plain"), b"content").unwrap();
    let missing = Err(Error::Io(ErrorKind::NotFound));
    assert_eq!(
        age_encrypt_file(&path("absent"), &path("out"), &[&recipient]),
        missing
    );
    assert_eq!(
        age_encrypt_file(&path("plain"), &path("absent/out"), &[&recipient]),
        missing
    );
    assert_eq!(common::dir_names(root.path()), ["plain"]);
}
