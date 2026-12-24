//! DE: RKEY-007/008: Cleanup darf niemals fremde Dateien am Temp-Pfad löschen.
//! EN: RKEY-007/008: cleanup must never delete another file at the temporary path.
#![allow(clippy::unwrap_used)]
use super::{Overwrite, save, write_temp};
use crate::Error;
use crate::test_support::faults::{Action, Failure, Point, Scope};
use crate::test_support::fixture::{KEY, Keys, plan};
use std::fs;
use std::io::ErrorKind;

#[test]
fn rkey007_existing_valid_temp_collision_is_preserved() {
    let root = tempfile::tempdir().unwrap();
    let keys = Keys::new(KEY);
    let temp = root.path().join("existing.json");
    let output = root.path().join("new.json");
    save(&keys.old, &temp, Overwrite::No).unwrap();
    let before = fs::read(&temp).unwrap();
    let result = write_temp(
        &temp,
        &output,
        keys.new.to_json().unwrap().as_bytes(),
        Overwrite::No,
        (true, true),
    );
    assert!(matches!(result, Err(Error::Io(ErrorKind::AlreadyExists))));
    assert!(temp.exists(), "foreign temp deleted");
    assert!(fs::read(&temp).unwrap() == before, "foreign temp changed");
    assert!(!output.exists());
    keys.assert_valid(&temp, &keys.old);
}

#[test]
fn rkey008_preopen_failure_does_not_cleanup_an_unowned_path() {
    let root = tempfile::tempdir().unwrap();
    let keys = Keys::new(KEY);
    let temp = root.path().join("existing.json");
    let output = root.path().join("new.json");
    save(&keys.old, &temp, Overwrite::No).unwrap();
    let scope = Scope::new(
        root.path(),
        plan(
            Point::BeforeOpen,
            Action::Fail(Failure::Kind(ErrorKind::PermissionDenied)),
        ),
    );
    let result = write_temp(
        &temp,
        &output,
        keys.new.to_json().unwrap().as_bytes(),
        Overwrite::Yes,
        (false, true),
    );
    let trace = scope.finish();
    assert!(matches!(
        result,
        Err(Error::Io(ErrorKind::PermissionDenied))
    ));
    assert!(
        !trace.contains(&Point::BeforeRemoveFile),
        "unowned cleanup attempted"
    );
    assert!(!output.exists());
    keys.assert_valid(&temp, &keys.old);
}
