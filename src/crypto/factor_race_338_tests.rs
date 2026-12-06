//! DE: Unsichere Faktorbereitstellung verweigern. EN: Refuse unsafe factor staging.
#![allow(clippy::unwrap_used)]
use super::Factor;
use std::{fs, os::unix::fs::PermissionsExt};

#[test]
fn race_338_factor_refuses_unprotected_staging_before_create() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("factor");
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o777)).unwrap();
    assert!(Factor::create(&target).is_err());
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    Factor::create(&target).unwrap();
    assert!(Factor::read(&target).is_ok());
}
