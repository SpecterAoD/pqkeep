//! DE: Überschreiben nur im geschützten Zielordner. EN: Replace only in a protected directory.
#![allow(clippy::unwrap_used)]

use super::{Overwrite, write_temp};
use std::{fs, os::unix::fs::PermissionsExt};

#[test]
fn race_338_overwrite_requires_a_protected_parent() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("key");
    let temp = root.path().join("stage");
    fs::write(&target, b"original").unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o777)).unwrap();
    assert!(write_temp(&temp, &target, b"prepared", Overwrite::Yes, false).is_err());
    assert!(!temp.exists());
    assert_eq!(fs::read(&target).unwrap(), b"original");
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    write_temp(&temp, &target, b"prepared", Overwrite::Yes, false).unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"prepared");
}
