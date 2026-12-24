//! #465: `Leftover::remove` removes only objects of the own account.
#![allow(clippy::unwrap_used)]

use super::Leftover;

#[test]
fn own_leftover_is_own() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("own");
    std::fs::write(&path, b"rest").unwrap();
    assert!(Leftover::bind(&path).unwrap().is_own());
}

/// An object swapped in under the name is no longer the bound own
/// leftover – even if it belongs to the own account itself.
#[test]
fn swapped_object_is_not_the_bound_leftover() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rest");
    std::fs::write(&path, b"rest").unwrap();
    let bound = Leftover::bind(&path).unwrap();
    std::fs::rename(&path, dir.path().join("away")).unwrap();
    std::fs::write(&path, b"other").unwrap();
    assert!(!bound.is_own());
}

/// A root-owned file is not own for a regular account.
#[test]
fn root_owned_file_is_not_own() {
    let root = rustix::process::geteuid().is_root();
    assert_eq!(
        Leftover::bind(std::path::Path::new("/etc/passwd"))
            .unwrap()
            .is_own(),
        root
    );
}
