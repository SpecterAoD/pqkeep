//! Races on the target and the temporary file (#338): a concurrent process swaps names between our
//! steps. Existing targets are never replaced, foreign objects are never published or removed.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use crate::age_decrypt_file;
use crate::test_support::{AgeCase, Keys, assert_no_temps, plan};
use pqkeep_container::Error;
use pqkeep_container::envelope::{Overwrite, save};
use pqkeep_container::io::TempOutput;
use pqkeep_container::test_support::faults::{Action, Failure, Point, Scope};
use pqkeep_container::test_support::named_temps_only;
use pqkeep_container::test_support::switches::{
    hard_links_like_vfat, without_proc, without_rename_noreplace,
};

const FOREIGN: &[u8] = b"foreign content";
const SHARED: Error = Error::InvalidInput {
    field: "shared_directory",
};

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn count(dir: &Path) -> usize {
    fs::read_dir(dir).unwrap().count()
}

fn create_target(temp: &Path) {
    fs::write(temp.with_file_name("out"), FOREIGN).unwrap();
}

#[test]
fn fallback_without_hard_links_never_overwrites() {
    let case = AgeCase::new(100);
    case.encrypt().unwrap();
    let key = case.unlock();
    let out = case.root.path().join("out");
    let _named = named_temps_only();
    let unsupported = Action::Fail(Failure::Kind(ErrorKind::Unsupported));
    let scope = Scope::sequence(
        case.root.path(),
        vec![
            plan(Point::BeforeHardLink, unsupported),
            plan(Point::BeforeRename, Action::Run(create_target)),
        ],
    );
    let result = age_decrypt_file(&case.encrypted, &out, &key);
    scope.finish();
    assert_eq!(result, Err(Error::Io(ErrorKind::AlreadyExists)));
    assert_eq!(fs::read(&out).unwrap(), FOREIGN);
}

fn swap_for_symlink(temp: &Path) {
    // An unnamed temporary file has no name to move away.
    let _ = fs::rename(temp, temp.with_file_name("moved"));
    let fake = temp.with_file_name("fake");
    fs::write(&fake, FOREIGN).unwrap();
    symlink(fake, temp).unwrap();
}

fn swap_for_file(temp: &Path) {
    let _ = fs::rename(temp, temp.with_file_name("moved"));
    fs::write(temp, FOREIGN).unwrap();
}

fn swapped_temp(swap: fn(&Path), named: bool) {
    let case = AgeCase::new(100);
    case.encrypt().unwrap();
    let key = case.unlock();
    let out = case.root.path().join("out");
    let _named = named.then(named_temps_only);
    let scope = Scope::new(
        case.root.path(),
        plan(Point::BeforePublish, Action::Run(swap)),
    );
    let result = age_decrypt_file(&case.encrypted, &out, &key);
    scope.finish();
    if result.is_ok() {
        assert!(!fs::symlink_metadata(&out).unwrap().is_symlink());
        case.assert_plaintext(&out);
    } else {
        assert!(fs::symlink_metadata(&out).is_err(), "foreign object kept");
    }
}

#[test]
fn swapped_temp_file_is_never_published() {
    for named in [false, true] {
        swapped_temp(swap_for_symlink, named);
        swapped_temp(swap_for_file, named);
    }
}

#[test]
fn unnamed_temp_leaves_no_name_after_failure() {
    let case = AgeCase::new(100);
    case.encrypt().unwrap();
    let key = case.unlock();
    let full = Action::Fail(Failure::Kind(ErrorKind::StorageFull));
    let scope = Scope::new(case.root.path(), plan(Point::BeforeFileSync, full));
    let result = age_decrypt_file(&case.encrypted, &case.root.path().join("out"), &key);
    scope.finish();
    assert_eq!(result, Err(Error::Io(ErrorKind::StorageFull)));
    let mut names: Vec<_> = fs::read_dir(case.root.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(names, ["age.key.json", "encrypted", "source"]);
}

fn swap_target(temp: &Path) {
    let target = temp.with_file_name("out");
    fs::rename(&target, temp.with_file_name("moved")).unwrap();
    fs::write(target, FOREIGN).unwrap();
}

/// A target swapped right after publishing is an error, never a success; the foreign file stays and
/// our moved plaintext is emptied.
#[test]
fn swapped_target_after_publishing_is_reported() {
    for hard_links in [true, false] {
        let case = AgeCase::new(100);
        case.encrypt().unwrap();
        let key = case.unlock();
        let out = case.root.path().join("out");
        let _vfat = (!hard_links).then(hard_links_like_vfat);
        let _named = (!hard_links).then(named_temps_only);
        let scope = Scope::new(
            case.root.path(),
            plan(Point::AfterPublish, Action::Run(swap_target)),
        );
        let result = age_decrypt_file(&case.encrypted, &out, &key);
        scope.finish();
        assert_eq!(result, Err(Error::Io(ErrorKind::InvalidData)));
        assert_eq!(fs::read(&out).unwrap(), FOREIGN);
        let moved = fs::metadata(case.root.path().join("moved")).unwrap();
        assert_eq!(moved.len(), 0, "plaintext left under the moved name");
    }
}

fn occupy(temp: &Path) {
    fs::write(temp, FOREIGN).unwrap();
}

#[test]
fn foreign_file_under_the_temporary_name_is_neither_used_nor_removed() {
    let case = AgeCase::new(100);
    let _named = named_temps_only();
    let scope = Scope::new(
        case.root.path(),
        plan(Point::BeforeOpen, Action::Run(occupy)),
    );
    let result = case.encrypt();
    scope.finish();
    assert_eq!(result, Err(Error::Io(ErrorKind::AlreadyExists)));
    assert!(!case.encrypted.exists());
    let kept = fs::read_dir(case.root.path())
        .unwrap()
        .filter(|entry| fs::read(entry.as_ref().unwrap().path()).unwrap() == FOREIGN)
        .count();
    assert_eq!(kept, 1, "foreign file lost");
}

fn key_file_in_directories(own_sticky: bool) {
    let keys = Keys::new(crate::AGE_HYBRID);
    for (mode, allowed) in [(0o700, true), (0o777, false), (0o1777, own_sticky)] {
        let root = tempfile::tempdir().unwrap();
        chmod(root.path(), mode);
        let target = root.path().join("key.json");
        let result = save(&keys.old, &target, Overwrite::No);
        if allowed {
            assert_eq!(result, Ok(()), "{mode:o}");
            keys.assert_valid(&target, &keys.old);
            assert_eq!(count(root.path()), 1);
        } else {
            assert_eq!(result, Err(SHARED), "{mode:o}");
            assert_eq!(count(root.path()), 0, "{mode:o}");
        }
    }
}

#[test]
fn key_file_without_hard_links_needs_an_unshared_directory() {
    let _vfat = hard_links_like_vfat();
    key_file_in_directories(true);
    // Check, then rename: the sticky bit protects existing entries, not free names (#440).
    let _rename = without_rename_noreplace();
    key_file_in_directories(false);
}

#[test]
fn key_file_without_atomic_publishing_never_replaces_a_target() {
    let _vfat = hard_links_like_vfat();
    let _rename = without_rename_noreplace();
    let keys = Keys::new(crate::AGE_HYBRID);
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("out");
    let scope = Scope::new(
        root.path(),
        plan(Point::BeforeRename, Action::Run(create_target)),
    );
    let result = save(&keys.old, &target, Overwrite::No);
    scope.finish();
    assert_eq!(result, Err(Error::Io(ErrorKind::AlreadyExists)));
    assert_eq!(fs::read(&target).unwrap(), FOREIGN);
    assert_eq!(count(root.path()), 1);
}

#[test]
fn output_without_proc_needs_an_unshared_directory() {
    let _no_proc = without_proc();
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("out");
    chmod(root.path(), 0o777);
    assert_eq!(TempOutput::file(&target).err(), Some(SHARED));
    assert_eq!(count(root.path()), 0);
    chmod(root.path(), 0o700);
    let (output, file) = TempOutput::file(&target).unwrap();
    drop(file);
    output.publish().unwrap();
    assert!(target.is_file());
    assert_no_temps(root.path());
}

#[test]
fn link_by_handle_reports_the_real_cause() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("a");
    fs::write(&source, b"own").unwrap();
    let handle = fs::File::open(&source).unwrap();
    let linked = pqkeep_container::test_support::link_handle(&handle, &root.path().join("b"));
    assert!(linked.unwrap(), "control: link works");
    let too_long = root.path().join("x".repeat(256));
    let error = pqkeep_container::test_support::link_handle(&handle, &too_long).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidFilename);
}
