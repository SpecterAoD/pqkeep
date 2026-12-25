//! REC-010–013: real core operations, acknowledged termination and a fresh process.
#![allow(clippy::unwrap_used)]

use crate::age::age_key;
use crate::age::{age_decrypt_file, age_encrypt_file};
use crate::crash_driver_tests::{self as driver, Captured, Operation, Request};
use crate::passphrase::NewPassphrase;
use crate::{Result, envelope};
use pqkeep_age::test_support::{AgeCase, Keys};
use pqkeep_container::test_support::faults::{Point, checkpoint};
use pqkeep_container::test_support::fixture::TestPassphrase;
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) fn execute(request: &Request, pass: Option<&TestPassphrase>) -> Result<()> {
    let root = &request.root;
    match request.operation {
        Operation::Key => save_next(root, "key.json"),
        Operation::Rekey | Operation::RekeyBackup => rekey(root, pass.unwrap()),
        Operation::Encrypt => encrypt(root),
        Operation::Decrypt => decrypt(root, "out", pass.unwrap()),
        Operation::Many => {
            for (i, name) in ["first.json", "second.json", "third.json"]
                .iter()
                .enumerate()
            {
                save_next(root, name)?;
                if i == 0 {
                    checkpoint(&root.join(name), Point::AfterFirstOperation)?;
                }
            }
            Ok(())
        }
        Operation::VerifyMany => verify_many(root, pass.unwrap()),
        Operation::VerifyKey => verify_key(&root.join("key.json"), pass.unwrap()),
        Operation::VerifyEncrypted => decrypt(root, "checked", pass.unwrap()),
        Operation::VerifyOutput => {
            decrypt(root, "checked", pass.unwrap())?;
            assert!(
                fs::read(root.join("checked"))? == fs::read(root.join("out"))?,
                "output changed"
            );
            Ok(())
        }
    }
}

fn rekey(root: &Path, pass: &TestPassphrase) -> Result<()> {
    let source = root.join("keys/key.json");
    let backup = root.join("backups/key.json");
    let loaded = envelope::RekeyFile::open(&source, &crate::KEY_ALGORITHMS)?;
    let mut options = envelope::RekeyOptions::new(&source);
    options.overwrite = envelope::Overwrite::Yes;
    options.backup = Some(&backup);
    // Same generated passphrase isolates the storage commit; separate tests change it.
    loaded.write(&options, pass.passphrase(), pass)
}

fn save_next(root: &Path, name: &str) -> Result<()> {
    let key = envelope::load(&root.join("next.json"), &crate::KEY_ALGORITHMS)?.0;
    envelope::save(&key, &root.join(name), envelope::Overwrite::Yes)
}

fn verify_key(path: &Path, pass: &TestPassphrase) -> Result<()> {
    envelope::load(path, &crate::KEY_ALGORITHMS)?
        .0
        .unlock(pass.passphrase())
        .map(|_| ())
}

fn verify_many(root: &Path, pass: &TestPassphrase) -> Result<()> {
    verify_key(&root.join("first.json"), pass)?;
    assert!(!root.join("second.json").exists() && !root.join("third.json").exists());
    Ok(())
}

// Named temporary files, as on file systems without `O_TMPFILE`: only they leave something to
// measure. The unnamed case is covered by `age_io_tests`.
fn encrypt(root: &Path) -> Result<()> {
    let key = envelope::load(&root.join("age.key.json"), &crate::KEY_ALGORITHMS)?.0;
    let recipient = age_key::recipient(key.public_key()).unwrap();
    let _named = pqkeep_container::test_support::named_temps_only();
    age_encrypt_file(&root.join("source"), &root.join("encrypted"), &[&recipient])
}

fn decrypt(root: &Path, target: &str, pass: &TestPassphrase) -> Result<()> {
    let key = envelope::load(&root.join("age.key.json"), &crate::KEY_ALGORITHMS)?.0;
    let key = key.unlock(pass.passphrase())?;
    let _named = pqkeep_container::test_support::named_temps_only();
    age_decrypt_file(&root.join("encrypted"), &root.join(target), &key)
}

/// Interrupts a write behind the age header, in the encrypted content.
const BEHIND_HEADER: usize = 20_000;

fn pauses(written: usize) -> Vec<(Point, Option<usize>)> {
    vec![
        (Point::BeforeOpen, None),
        (Point::AfterTempCreate, None),
        (Point::Write, Some(written)),
        (Point::BeforePublish, None),
        (Point::AfterPublish, None),
    ]
}

fn quiet(captured: &Captured) {
    assert!(captured.err.is_empty(), "child stderr");
}

/// Names and content of the temporary files in `root`.
fn stale(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut paths: Vec<_> = fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.file_name().unwrap().to_string_lossy().contains(".tmp-"))
        .collect();
    paths.sort();
    paths
        .into_iter()
        .map(|p| {
            let data = fs::read(&p).unwrap();
            (p, data)
        })
        .collect()
}

fn save_as_next(keys: &Keys, root: &Path) {
    envelope::save(&keys.new, &root.join("next.json"), envelope::Overwrite::No).unwrap();
}

#[test]
fn rec010_011_key_replace_crashes_preserve_valid_state() {
    let keys = Keys::new(crate::AGE_HYBRID);
    for (point, after) in pauses(1) {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("key.json");
        envelope::save(&keys.old, &target, envelope::Overwrite::No).unwrap();
        save_as_next(&keys, root.path());
        let before = fs::read(&target).unwrap();
        let mut request = Request::new(root.path(), Operation::Key, Some(point));
        request.after = after;
        let captured = driver::run(&request, Some(keys.credentials()), true);
        quiet(&captured);
        keys.assert_no_secrets(&String::from_utf8_lossy(&captured.out));
        keys.assert_no_secrets(&String::from_utf8_lossy(&captured.err));
        let expected = if point == Point::AfterPublish {
            &keys.new
        } else {
            &keys.old
        };
        keys.assert_valid(&target, expected);
        if point != Point::AfterPublish {
            assert!(fs::read(&target).unwrap() == before, "old key changed");
        }
        let left = stale(root.path());
        let none = point == Point::BeforeOpen || point == Point::AfterPublish;
        assert_eq!(left.len(), usize::from(!none));
        let restart = Request::new(root.path(), Operation::VerifyKey, None);
        quiet(&driver::run(&restart, Some(keys.credentials()), false));
        keys.assert_valid(&target, expected);
        assert!(stale(root.path()) == left, "leftover changed");
    }
}

#[test]
fn rec010_011_new_key_crashes_leave_absent_or_valid_target() {
    let keys = Keys::new(crate::AGE_HYBRID);
    for (point, after) in pauses(1) {
        let root = tempfile::tempdir().unwrap();
        save_as_next(&keys, root.path());
        let mut request = Request::new(root.path(), Operation::Key, Some(point));
        request.after = after;
        quiet(&driver::run(&request, None, true));
        let target = root.path().join("key.json");
        if point == Point::AfterPublish {
            keys.assert_valid(&target, &keys.new);
        } else {
            assert!(!target.exists());
        }
        let left = stale(root.path());
        let none = point == Point::BeforeOpen || point == Point::AfterPublish;
        assert_eq!(left.len(), usize::from(!none));
        if point == Point::Write {
            assert_eq!(left[0].1.len(), 1);
        }
        let restart = Request::new(root.path(), Operation::Key, None);
        quiet(&driver::run(&restart, None, false));
        keys.assert_valid(&target, &keys.new);
        assert!(stale(root.path()) == left, "leftover changed");
    }
}

#[test]
fn rec010_011_encrypt_crashes_preserve_the_source_and_restart_safely() {
    for (point, after) in pauses(BEHIND_HEADER) {
        let case = AgeCase::new(65_537);
        let root = case.root.path();
        let source = fs::read(&case.source).unwrap();
        let mut request = Request::new(root, Operation::Encrypt, Some(point));
        request.after = after;
        let captured = driver::run(&request, None, true);
        quiet(&captured);
        case.assert_no_secrets(&String::from_utf8_lossy(&captured.out));
        assert!(fs::read(&case.source).unwrap() == source, "source changed");
        let published = point == Point::AfterPublish;
        assert_eq!(case.encrypted.exists(), published);
        let left = stale(root);
        assert_eq!(left.len(), usize::from(point != Point::BeforeOpen));
        let op = if published {
            Operation::VerifyEncrypted
        } else {
            Operation::Encrypt
        };
        let restart = Request::new(root, op, None);
        quiet(&driver::run(&restart, Some(case.credentials()), false));
        case.assert_valid(&root.join("valid"));
        assert!(fs::read(&case.source).unwrap() == source, "source changed");
        assert!(stale(root) == left, "leftover changed");
    }
}

#[test]
fn rec010_011_decrypt_crashes_never_publish_partial_plaintext() {
    for (point, after) in pauses(1) {
        let case = AgeCase::new(65_537);
        let root = case.root.path();
        case.encrypt().unwrap();
        let before = fs::read(&case.encrypted).unwrap();
        let mut request = Request::new(root, Operation::Decrypt, Some(point));
        request.after = after;
        quiet(&driver::run(&request, Some(case.credentials()), true));
        let target = root.join("out");
        let published = point == Point::AfterPublish;
        assert_eq!(target.exists(), published);
        let left = stale(root);
        assert_eq!(left.len(), usize::from(point != Point::BeforeOpen));
        let op = if published {
            Operation::VerifyOutput
        } else {
            Operation::Decrypt
        };
        let restart = Request::new(root, op, None);
        quiet(&driver::run(&restart, Some(case.credentials()), false));
        case.assert_plaintext(&target);
        assert!(
            fs::read(&case.encrypted).unwrap() == before,
            "encrypted file changed"
        );
        assert!(stale(root) == left, "leftover changed");
    }
}

#[test]
fn rec013_multistage_kill_distinguishes_committed_pending_and_unstarted() {
    let keys = Keys::new(crate::AGE_HYBRID);
    for point in [Point::AfterFirstOperation, Point::BeforePublish] {
        let root = tempfile::tempdir().unwrap();
        save_as_next(&keys, root.path());
        let mut request = Request::new(root.path(), Operation::Many, Some(point));
        if point == Point::BeforePublish {
            request.occurrence = 2;
        }
        quiet(&driver::run(&request, Some(keys.credentials()), true));
        let first = root.path().join("first.json");
        keys.assert_valid(&first, &keys.new);
        let committed = fs::read(&first).unwrap();
        assert!(!root.path().join("second.json").exists());
        assert!(!root.path().join("third.json").exists());
        let left = stale(root.path());
        assert_eq!(left.len(), usize::from(point == Point::BeforePublish));
        let restart = Request::new(root.path(), Operation::VerifyMany, None);
        quiet(&driver::run(&restart, Some(keys.credentials()), false));
        assert!(fs::read(&first).unwrap() == committed, "first key changed");
        assert!(stale(root.path()) == left, "leftover changed");
    }
}

#[test]
fn rec010_control_releases_checkpoint_and_reports_success() {
    let keys = Keys::new(crate::AGE_HYBRID);
    let root = tempfile::tempdir().unwrap();
    save_as_next(&keys, root.path());
    let request = Request::new(root.path(), Operation::Key, Some(Point::BeforePublish));
    quiet(&driver::run(&request, None, false));
    keys.assert_valid(&root.path().join("key.json"), &keys.new);
}
