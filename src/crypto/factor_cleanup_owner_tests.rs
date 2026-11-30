//! DE: Eine vor `open_new` erzeugte fremde Temp-Kollision muss erhalten bleiben.
//! EN: A foreign temporary collision created before `open_new` must be preserved.
#![allow(clippy::unwrap_used)]
use crate::fault_fixture_tests::plan;
use crate::fault_io_tests::{Action, Point, Scope};
use crate::{Error, crypto::factor::Factor};
use std::{io::ErrorKind, path::Path};

fn collide(path: &Path) {
    std::fs::write(path, b"public foreign collision").unwrap();
}

#[test]
fn failed_factor_create_new_preserves_the_foreign_temporary_collision() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("factor");
    let scope = Scope::new(root.path(), plan(Point::BeforeOpen, Action::Run(collide)));
    let result = Factor::create(&target);
    let trace = scope.finish();
    assert_eq!(result, Err(Error::Io(ErrorKind::AlreadyExists)));
    assert!(!target.exists());
    let entries: Vec<_> = std::fs::read_dir(root.path()).unwrap().collect();
    assert_eq!(entries.len(), 1);
    let foreign = entries[0].as_ref().unwrap().path();
    assert_eq!(std::fs::read(foreign).unwrap(), b"public foreign collision");
    assert!(!trace.contains(&Point::BeforeRemoveFile));
}
