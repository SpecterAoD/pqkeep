//! DE: Fehlerpfade des hybriden age-Dateiadapters. EN: Hybrid age file adapter failure paths.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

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

fn exit_before_publish(_: &Path) {
    // DE/EN: process::exit umgeht Drop wie ein harter Abbruch, ohne Core-Datei / bypass Drop without a core file.
    std::process::exit(42);
}

fn crash_child(root: &Path) {
    let mode = std::env::var("PQKEEP_AGE_CRASH_MODE").unwrap();
    let scope = Scope::new(
        root,
        plan(Point::BeforePublish, Action::Run(exit_before_publish)),
    );
    let result = if mode == "encrypt" {
        let recipient = fs::read_to_string(root.join("recipient")).unwrap();
        super::age_encrypt_file(
            &root.join("source"),
            &root.join("encrypted"),
            &[recipient.trim()],
        )
    } else {
        assert_eq!(mode, "decrypt", "unknown crash probe mode");
        super::age_decrypt_file(
            &root.join("encrypted"),
            &root.join("restored"),
            &root.join("identity"),
        )
    };
    scope.finish();
    assert!(result.is_err(), "before-publish exit hook did not fire");
}

fn write_crash_fixture(root: &Path) -> String {
    let identity = age::pq::Identity::generate();
    let recipient = identity.to_public().to_string();
    fs::write(root.join("source"), vec![0x5a; 65_537]).unwrap();
    fs::write(root.join("identity"), identity.to_string().expose_secret()).unwrap();
    fs::set_permissions(root.join("identity"), fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(root.join("recipient"), &recipient).unwrap();
    recipient
}

fn run_crash_mode(root: &Path, mode: &str, recipient: &str) {
    if mode == "decrypt" {
        super::age_encrypt_file(&root.join("source"), &root.join("encrypted"), &[recipient])
            .unwrap();
    }
    let test_name = "files::age_io_tests::age_process_exit_before_publish_leaves_no_output_on_tmpfile_filesystem";
    let result = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name])
        .env("PQKEEP_AGE_CRASH_CHILD", root)
        .env("PQKEEP_AGE_CRASH_MODE", mode)
        .status()
        .unwrap();
    assert_eq!(
        result.code(),
        Some(42),
        "{mode} child did not reach exit hook"
    );
    let target = if mode == "encrypt" {
        "encrypted"
    } else {
        "restored"
    };
    assert!(
        !root.join(target).exists(),
        "{mode} published output before authenticated completion"
    );
    assert_no_temps(root);
}

#[test]
fn age_process_exit_before_publish_leaves_no_output_on_tmpfile_filesystem() {
    if let Some(root) = std::env::var_os("PQKEEP_AGE_CRASH_CHILD") {
        crash_child(Path::new(&root));
        return;
    }
    let root = tempfile::tempdir().unwrap();
    // DE/EN: Dieser Nachweis gilt nur für namenlose Linux-Temporärdateien / require O_TMPFILE.
    assert!(
        crate::fsutil::open_unnamed(&root.path().join(".probe"))
            .unwrap()
            .is_some(),
        "O_TMPFILE unavailable: crash cleanup cannot be asserted here"
    );
    let recipient = write_crash_fixture(root.path());
    for mode in ["encrypt", "decrypt"] {
        run_crash_mode(root.path(), mode, &recipient);
    }
}
