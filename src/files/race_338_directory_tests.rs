//! DE: Ordnerstaging vor der Erstellung verweigern. EN: Refuse directory staging before creation.
#![allow(clippy::unwrap_used)]
use super::output::TempOutput;
use std::{fs, os::unix::fs::PermissionsExt};

#[test]
fn race_338_directory_restore_requires_a_protected_namespace() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("out");
    let sentinel = root.path().join("existing");
    fs::write(&sentinel, b"existing").unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o777)).unwrap();
    assert!(TempOutput::dir(&target).is_err());
    assert!(TempOutput::scratch_dir(&target).is_err());
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    TempOutput::dir(&target).unwrap().publish().unwrap();
    assert!(target.is_dir());
    assert_eq!(fs::read(sentinel).unwrap(), b"existing");
}
