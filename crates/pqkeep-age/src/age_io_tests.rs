//! DE: Fehlerpfade des hybriden age-Dateiadapters. EN: Hybrid age file adapter failure paths.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;

use crate::test_support::{age_key_file, assert_no_temps, plan, rewrite_same_length, unlock};
use pqkeep_container::test_support::faults::{Action, Failure, Point, Scope};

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
    let _named = pqkeep_container::test_support::named_temps_only();
    for point in [Point::Write, Point::BeforeFileSync, Point::BeforePublish] {
        let scope = Scope::new(
            root.path(),
            plan(point, Action::Fail(Failure::Kind(ErrorKind::StorageFull))),
        );
        // DE/EN: Speicher voll ist ein E/A-Fehler, kein Kryptofehler / storage full is I/O, not crypto.
        assert_eq!(
            crate::age_encrypt_file(&source, &target, &[&recipient]),
            Err(pqkeep_container::Error::Io(ErrorKind::StorageFull))
        );
        scope.finish();
        assert!(!target.exists());
        assert_no_temps(root.path());
    }
    crate::age_encrypt_file(&source, &target, &[&recipient]).unwrap();
    assert!(target.exists());
    assert_no_temps(root.path());
}

/// The header writer of age makes one attempt per piece; the kernel may accept fewer bytes.
#[test]
fn short_and_interrupted_header_writes_are_continued() {
    let root = tempfile::tempdir().unwrap();
    let (source, encrypted) = (root.path().join("source"), root.path().join("encrypted"));
    let (pass, recipient) = age_key_file(&root.path().join("age.key.json"));
    let key = unlock(&root.path().join("age.key.json"), &pass);
    fs::write(&source, vec![0x5a; 65_537]).unwrap();
    for (index, action) in [Action::Short(1), Action::Interrupt]
        .into_iter()
        .enumerate()
    {
        let scope = Scope::new(root.path(), plan(Point::Write, action));
        crate::age_encrypt_file(&source, &encrypted, &[&recipient]).unwrap();
        scope.finish();
        let target = root.path().join(format!("restored-{index}"));
        crate::age_decrypt_file(&encrypted, &target, &key).unwrap();
        assert_eq!(fs::read(&target).unwrap(), fs::read(&source).unwrap());
        fs::remove_file(&encrypted).unwrap();
    }
}

#[test]
fn age_decrypt_io_failures_leave_no_plaintext_file() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let encrypted = root.path().join("encrypted");
    let target = root.path().join("restored");
    let (pass, recipient) = age_key_file(&root.path().join("age.key.json"));
    let key = unlock(&root.path().join("age.key.json"), &pass);
    fs::write(&source, vec![0x5a; 65_537]).unwrap();
    crate::age_encrypt_file(&source, &encrypted, &[&recipient]).unwrap();
    let _named = pqkeep_container::test_support::named_temps_only();
    for point in [Point::Write, Point::BeforeFileSync, Point::BeforePublish] {
        let scope = Scope::new(
            root.path(),
            plan(point, Action::Fail(Failure::Kind(ErrorKind::StorageFull))),
        );
        // DE/EN: Kein Exit 3 (falscher Schlüssel/Manipulation) bei vollem Speicher / no exit 3 on full storage.
        assert_eq!(
            crate::age_decrypt_file(&encrypted, &target, &key),
            Err(pqkeep_container::Error::Io(ErrorKind::StorageFull))
        );
        scope.finish();
        assert!(!target.exists());
        assert_no_temps(root.path());
    }
    crate::age_decrypt_file(&encrypted, &target, &key).unwrap();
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
    let _named = pqkeep_container::test_support::named_temps_only();
    let scope = Scope::new(
        root.path(),
        plan(Point::BeforePublish, Action::Run(create_foreign_target)),
    );
    let result = crate::age_encrypt_file(&source, &target, &[&recipient]);
    scope.finish();
    assert_eq!(
        result,
        Err(pqkeep_container::Error::Io(ErrorKind::AlreadyExists))
    );
    assert_eq!(fs::read(&target).unwrap(), FOREIGN);
    assert_no_temps(root.path());
}

#[test]
fn age_decrypt_racing_target_is_never_overwritten() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let encrypted = root.path().join("encrypted");
    let target = root.path().join("target");
    let (pass, recipient) = age_key_file(&root.path().join("age.key.json"));
    let key = unlock(&root.path().join("age.key.json"), &pass);
    fs::write(&source, b"plain").unwrap();
    crate::age_encrypt_file(&source, &encrypted, &[&recipient]).unwrap();
    let _named = pqkeep_container::test_support::named_temps_only();
    let scope = Scope::new(
        root.path(),
        plan(Point::BeforePublish, Action::Run(create_foreign_target)),
    );
    let result = crate::age_decrypt_file(&encrypted, &target, &key);
    scope.finish();
    assert_eq!(
        result,
        Err(pqkeep_container::Error::Io(ErrorKind::AlreadyExists))
    );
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
        crate::age_encrypt_file(
            &root.join("source"),
            &root.join("encrypted"),
            &[recipient.trim()],
        )
    } else {
        assert_eq!(mode, "decrypt", "unknown crash probe mode");
        let pass = fs::read_to_string(root.join("pass")).unwrap();
        let key = unlock(&root.join("age.key.json"), pass.trim());
        crate::age_decrypt_file(&root.join("encrypted"), &root.join("restored"), &key)
    };
    scope.finish();
    assert!(result.is_err(), "before-publish exit hook did not fire");
}

fn write_crash_fixture(root: &Path) -> String {
    let (pass, recipient) = age_key_file(&root.join("age.key.json"));
    fs::write(root.join("source"), vec![0x5a; 65_537]).unwrap();
    // DE/EN: Testpassphrase für den Kindprozess, zur Laufzeit erzeugt / runtime test passphrase.
    fs::write(root.join("pass"), &pass).unwrap();
    fs::write(root.join("recipient"), &recipient).unwrap();
    recipient
}

fn run_crash_mode(root: &Path, mode: &str, recipient: &str) {
    if mode == "decrypt" {
        crate::age_encrypt_file(&root.join("source"), &root.join("encrypted"), &[recipient])
            .unwrap();
    }
    let test_name =
        "age_io_tests::age_process_exit_before_publish_leaves_no_output_on_tmpfile_filesystem";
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
        pqkeep_container::test_support::open_unnamed(&root.path().join(".probe"))
            .unwrap()
            .is_some(),
        "O_TMPFILE unavailable: crash cleanup cannot be asserted here"
    );
    let recipient = write_crash_fixture(root.path());
    for mode in ["encrypt", "decrypt"] {
        run_crash_mode(root.path(), mode, &recipient);
    }
}

/// DE: Ein voller gesperrter Bereich (Anbieter meldet `OutOfMemory`) wird als solcher gemeldet, nicht als „other“.
/// EN: A full locked region (provider reports `OutOfMemory`) is reported as such, not as "other".
#[test]
fn an_exhausted_region_is_reported_as_out_of_memory() {
    let error = std::io::Error::from(ErrorKind::OutOfMemory);
    let reported = pqkeep_container::crypto::guarded::outcome(
        pqkeep_container::crypto::guarded::io(&error),
        pqkeep_container::Error::Decrypt,
    );
    assert_eq!(
        reported,
        Err(pqkeep_container::Error::Io(ErrorKind::OutOfMemory))
    );
    let other = std::io::Error::from(ErrorKind::Other);
    let reported = pqkeep_container::crypto::guarded::outcome(
        pqkeep_container::crypto::guarded::io(&other),
        pqkeep_container::Error::Decrypt,
    );
    assert_eq!(
        reported,
        Err(pqkeep_container::Error::Io(ErrorKind::Other)),
        "control"
    );
}

/// A source rewritten at equal length while it is read never becomes a valid file with mixed content (#397).
#[test]
fn age_encrypt_aborts_on_a_same_length_source_change() {
    let root = tempfile::tempdir().unwrap();
    let (source, target) = (root.path().join("source"), root.path().join("encrypted"));
    fs::write(&source, vec![b'A'; 300_000]).unwrap();
    let recipient = age::pq::Identity::generate().to_public().to_string();
    let scope = Scope::new(
        root.path(),
        plan(Point::AfterSourceOpen, Action::Run(rewrite_same_length)),
    );
    let result = crate::age_encrypt_file(&source, &target, &[&recipient]);
    scope.finish();
    let changed = pqkeep_container::Error::InvalidInput {
        field: "source_changed",
    };
    assert_eq!(result, Err(changed));
    assert!(!target.exists());
    assert_no_temps(root.path());
    // Positive control: works when unchanged.
    crate::age_encrypt_file(&source, &target, &[&recipient]).unwrap();
}
