//! #465: `Leftover::remove` removes only objects of the own account.
#![allow(clippy::unwrap_used)]

use std::fs;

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

#[test]
fn own_leftover_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rest");
    fs::write(&path, b"rest").unwrap();
    assert_eq!(Leftover::bind(&path).unwrap().remove(), Ok(()));
    assert!(!path.exists());
}

/// Neither another file nor a link to the bound object counts as the leftover; nothing is removed.
#[test]
fn a_swapped_name_is_refused_and_kept() {
    let swaps: [fn(&std::path::Path, &std::path::Path); 2] = [
        |_, name| fs::write(name, b"other").unwrap(),
        |object, name| std::os::unix::fs::symlink(object, name).unwrap(),
    ];
    for swap in swaps {
        let dir = tempfile::tempdir().unwrap();
        let (path, away) = (dir.path().join("rest"), dir.path().join("away"));
        fs::write(&path, b"rest").unwrap();
        let bound = Leftover::bind(&path).unwrap();
        fs::rename(&path, &away).unwrap();
        swap(&away, &path);
        assert!(!bound.is_own());
        let refused = crate::Error::Io(std::io::ErrorKind::InvalidData);
        assert_eq!(bound.remove(), Err(refused));
        assert!(fs::symlink_metadata(&path).is_ok(), "foreign name kept");
        assert_eq!(fs::read(&away).unwrap(), b"rest");
    }
}
