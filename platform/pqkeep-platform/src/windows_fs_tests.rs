#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;

/// DE: Schreiben + DELETE, Teilen ohne Löschen. EN: Write + DELETE, sharing without delete.
fn open_own(path: &Path) -> File {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .access_mode(0x4000_0000 | 0x0001_0000)
        .share_mode(0x1 | 0x2)
        .open(path)
        .unwrap()
}

#[test]
fn rename_by_handle_never_replaces_and_keeps_identity() {
    let dir = tempfile::tempdir().unwrap();
    let temp = dir.path().join("temp");
    let file = open_own(&temp);
    let id = file_id(&file).unwrap();
    std::fs::write(dir.path().join("taken"), b"fremd").unwrap();
    let err = rename_no_replace(&file, &dir.path().join("taken")).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(dir.path().join("taken")).unwrap(), b"fremd");
    rename_no_replace(&file, &dir.path().join("ziel")).unwrap();
    assert_eq!(file_id(&file).unwrap(), id);
    assert!(!temp.exists() && dir.path().join("ziel").exists());
}

#[test]
fn rename_by_handle_replaces_only_when_requested() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let target = dir.path().join("target");
    let file = open_own(&source);
    std::fs::write(&source, b"new").unwrap();
    std::fs::write(&target, b"old").unwrap();
    let id = file_id(&file).unwrap();
    rename_replace(&file, &target).unwrap();
    assert_eq!(file_id(&file).unwrap(), id);
    assert!(!source.exists());
    assert_eq!(std::fs::read(&target).unwrap(), b"new");
}

#[test]
fn open_without_delete_sharing_blocks_foreign_rename() {
    let dir = tempfile::tempdir().unwrap();
    let temp = dir.path().join("temp");
    let file = open_own(&temp);
    assert!(std::fs::rename(&temp, dir.path().join("weg")).is_err());
    delete_on_close(&file).unwrap();
    drop(file);
    assert!(!temp.exists());
}

#[test]
fn private_dir_is_created_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("privat");
    create_private_dir(&path).unwrap();
    assert!(path.is_dir());
    let err = create_private_dir(&path).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    std::fs::write(path.join("a"), b"x").unwrap();
    assert_eq!(std::fs::read(path.join("a")).unwrap(), b"x");
    let open_dir = |p: &Path| {
        OpenOptions::new()
            .access_mode(0x80 | 0x2_0000)
            .custom_flags(0x0200_0000)
            .open(p)
            .unwrap()
    };
    assert!(is_private_own(&open_dir(&path)).unwrap());
    // DE: Testordner liegt auf NTFS. EN: The test directory is on NTFS.
    assert!(persistent_acls(&open_dir(&path)).unwrap());
    // DE: Gewöhnlicher Ordner (geerbte Rechte) gilt nicht als eigener privater.
    // EN: A plain directory (inherited rights) does not count as our private one.
    let plain = dir.path().join("normal");
    std::fs::create_dir(&plain).unwrap();
    assert!(!is_private_own(&open_dir(&plain)).unwrap());
}

#[test]
fn private_dir_supports_long_paths_without_inheritance() {
    let root = tempfile::tempdir().unwrap();
    let mut parent = root.path().to_path_buf();
    for _ in 0..4 {
        parent.push("x".repeat(70));
        std::fs::create_dir(&parent).unwrap();
    }
    let ordinary = parent.join("ordinary");
    std::fs::create_dir(&ordinary).unwrap();
    assert!(ordinary.as_os_str().len() > 260);
    let private = parent.join("private");
    create_private_dir(&private).unwrap();
    let handle = OpenOptions::new()
        .access_mode(0x80 | 0x2_0000)
        .custom_flags(0x0200_0000)
        .open(&private)
        .unwrap();
    assert!(is_private_own(&handle).unwrap());
    assert!(
        !is_private_own(
            &OpenOptions::new()
                .access_mode(0x80 | 0x2_0000)
                .custom_flags(0x0200_0000)
                .open(&ordinary)
                .unwrap()
        )
        .unwrap()
    );
}
