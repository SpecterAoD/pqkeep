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
fn pending_file_collision_restores_deletion_and_success_keeps_bytes() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    std::fs::write(&target, b"existing").unwrap();
    let stage = dir.path().join("stage");
    let mut file = open_own(&stage);
    delete_on_close(&file).unwrap();
    file.write_all(b"verified").unwrap();
    let err = publish_pending(&file, &target, false).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    drop(file);
    assert!(!stage.exists());
    assert_eq!(std::fs::read(&target).unwrap(), b"existing");

    let mut file = open_own(&stage);
    delete_on_close(&file).unwrap();
    file.write_all(b"verified").unwrap();
    let output = dir.path().join("output");
    publish_pending(&file, &output, false).unwrap();
    drop(file);
    assert!(!stage.exists());
    assert_eq!(std::fs::read(output).unwrap(), b"verified");
}
