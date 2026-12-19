//! DE: Fehlerpfade des hybriden age-Dateiadapters. EN: Hybrid age file adapter failure paths.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use age::secrecy::ExposeSecret;

use crate::fault_fixture_tests::{assert_no_temps, plan};
use crate::fault_io_tests::{Action, Failure, Point, Scope};

const FOREIGN: &[u8] = b"foreign output / fremde Ausgabe";

fn create_foreign_target(temp: &Path) {
    fs::write(temp.parent().unwrap().join("target"), FOREIGN).unwrap();
}

#[test]
fn age_encrypt_io_failures_leave_no_final_or_temporary_file() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let target = root.path().join("encrypted");
    fs::write(&source, vec![0x5a; 65_537]).unwrap();
    let recipient = age::pq::Identity::generate().to_public().to_string();
    let _named = crate::fsutil::named_temps_only();
    for point in [Point::Write, Point::BeforeFileSync, Point::BeforePublish] {
        let scope = Scope::new(
            root.path(),
            plan(point, Action::Fail(Failure::Kind(ErrorKind::StorageFull))),
        );
        assert!(super::age_encrypt_file(&source, &target, &[&recipient]).is_err());
        scope.finish();
        assert!(!target.exists());
        assert_no_temps(root.path());
    }
    super::age_encrypt_file(&source, &target, &[&recipient]).unwrap();
    assert!(target.exists());
    assert_no_temps(root.path());
}

#[test]
fn age_decrypt_io_failures_leave_no_plaintext_file() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let encrypted = root.path().join("encrypted");
    let target = root.path().join("restored");
    let identity_file = root.path().join("identity");
    let identity = age::pq::Identity::generate();
    fs::write(&source, vec![0x5a; 65_537]).unwrap();
    fs::write(&identity_file, identity.to_string().expose_secret()).unwrap();
    fs::set_permissions(&identity_file, fs::Permissions::from_mode(0o600)).unwrap();
    super::age_encrypt_file(&source, &encrypted, &[&identity.to_public().to_string()]).unwrap();
    let _named = crate::fsutil::named_temps_only();
    for point in [Point::Write, Point::BeforeFileSync, Point::BeforePublish] {
        let scope = Scope::new(
            root.path(),
            plan(point, Action::Fail(Failure::Kind(ErrorKind::StorageFull))),
        );
        assert!(super::age_decrypt_file(&encrypted, &target, &identity_file).is_err());
        scope.finish();
        assert!(!target.exists());
        assert_no_temps(root.path());
    }
    super::age_decrypt_file(&encrypted, &target, &identity_file).unwrap();
    assert_eq!(fs::read(&target).unwrap(), fs::read(&source).unwrap());
    assert_no_temps(root.path());
}

#[test]
fn age_encrypt_racing_target_is_never_overwritten() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let target = root.path().join("target");
    fs::write(&source, b"plain").unwrap();
    let recipient = age::pq::Identity::generate().to_public().to_string();
    let _named = crate::fsutil::named_temps_only();
    let scope = Scope::new(
        root.path(),
        plan(Point::BeforePublish, Action::Run(create_foreign_target)),
    );
    let result = super::age_encrypt_file(&source, &target, &[&recipient]);
    scope.finish();
    assert_eq!(result, Err(crate::Error::Io(ErrorKind::AlreadyExists)));
    assert_eq!(fs::read(&target).unwrap(), FOREIGN);
    assert_no_temps(root.path());
}

#[test]
fn age_decrypt_racing_target_is_never_overwritten() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let encrypted = root.path().join("encrypted");
    let target = root.path().join("target");
    let identity_file = root.path().join("identity");
    let identity = age::pq::Identity::generate();
    fs::write(&source, b"plain").unwrap();
    fs::write(&identity_file, identity.to_string().expose_secret()).unwrap();
    fs::set_permissions(&identity_file, fs::Permissions::from_mode(0o600)).unwrap();
    super::age_encrypt_file(&source, &encrypted, &[&identity.to_public().to_string()]).unwrap();
    let _named = crate::fsutil::named_temps_only();
    let scope = Scope::new(
        root.path(),
        plan(Point::BeforePublish, Action::Run(create_foreign_target)),
    );
    let result = super::age_decrypt_file(&encrypted, &target, &identity_file);
    scope.finish();
    assert_eq!(result, Err(crate::Error::Io(ErrorKind::AlreadyExists)));
    assert_eq!(fs::read(&target).unwrap(), FOREIGN);
    assert_no_temps(root.path());
}
