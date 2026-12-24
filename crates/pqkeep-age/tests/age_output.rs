//! Output rules of the age adapter: an existing target is never replaced, missing paths are reported
//! as such, decrypted files are readable by the owner only.
#![allow(clippy::unwrap_used)]

#[path = "../../pqkeep-container/tests/common/allocator.rs"]
mod allocator;

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use pqkeep_age::{AGE_HYBRID, age_decrypt_file, age_encrypt_file, age_key};
use pqkeep_container::Error;
use pqkeep_container::passphrase::NewPassphrase;
use pqkeep_container::test_support::fixture::{key_file, new_passphrase};

fn dir_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn existing_targets_stay_and_new_ones_are_private() {
    let root = tempfile::tempdir().unwrap();
    let path = |name: &str| root.path().join(name);
    let pass = new_passphrase();
    let file = key_file(&pass, AGE_HYBRID);
    let recipient = age_key::recipient(file.public_key()).unwrap();
    let key = file.unlock(pass.passphrase()).unwrap();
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
        dir_names(root.path()),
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
    assert_eq!(dir_names(root.path()), ["plain"]);
}
