//! DE: #412: Windows-Zwischendateien und veröffentlichter Klartext bleiben privat.
//! EN: #412: Windows staging files and published plaintext remain private.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::io::output::TempOutput;
use crate::fsutil::handle_of;
use std::fs::{File, OpenOptions};
use std::io::Write;

#[test]
fn secret_file_blocks_inheritance_and_data_opens_through_publication() {
    let root = tempfile::tempdir().unwrap();
    let ordinary = root.path().join("ordinary");
    File::create(&ordinary).unwrap();
    // DE: Positivkontrolle: Ein normal erzeugtes Objekt erbt die ACL des Testordners.
    // EN: Positive control: an ordinary object inherits the test directory's ACL.
    assert!(!pqkeep_platform::is_private_own(&File::open(&ordinary).unwrap()).unwrap());

    let target = root.path().join("plain.txt");
    let (output, mut file) = TempOutput::secret_file(&target).unwrap();
    let handle = handle_of(&file).unwrap();
    assert!(pqkeep_platform::is_private_own(&handle).unwrap());
    assert!(OpenOptions::new().read(true).open(output.path()).is_err());
    assert!(OpenOptions::new().write(true).open(output.path()).is_err());
    drop(handle);
    file.write_all(b"synthetic output").unwrap();
    file.sync_all().unwrap();
    drop(file);
    output.publish().unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"synthetic output");
    assert!(pqkeep_platform::is_private_own(&File::open(target).unwrap()).unwrap());
}

#[test]
fn original_name_child_stays_private_when_published() {
    let root = tempfile::tempdir().unwrap();
    let scratch = TempOutput::scratch_dir(&root.path().join("archive.pqkf")).unwrap();
    crate::io::output::create_dir(scratch.path(), ["original"].into_iter()).unwrap();
    let child = scratch.path().join("original");
    let guard = crate::io::output_guard::Guard::dir(&child).unwrap().unwrap();
    assert!(pqkeep_platform::is_private_own(&guard.handle).unwrap());
    drop(guard);
    scratch
        .publish_child("original", &root.path().join("original"))
        .unwrap();
    let published = crate::io::output_guard::Guard::dir(&root.path().join("original"))
        .unwrap()
        .unwrap();
    assert!(pqkeep_platform::is_private_own(&published.handle).unwrap());
}

#[test]
fn implicit_archive_parent_stays_private_when_published() {
    let root = tempfile::tempdir().unwrap();
    let scratch = TempOutput::scratch_dir(&root.path().join("archive.pqkf")).unwrap();
    let file =
        crate::io::output::create_file(scratch.path(), ["implicit", "file"].into_iter()).unwrap();
    drop(file);
    let child = scratch.path().join("implicit");
    let guard = crate::io::output_guard::Guard::dir(&child).unwrap().unwrap();
    assert!(pqkeep_platform::is_private_own(&guard.handle).unwrap());
    drop(guard);
    scratch
        .publish_child("implicit", &root.path().join("implicit"))
        .unwrap();
}

#[test]
fn unprotected_existing_archive_directory_is_rejected_before_use() {
    let root = tempfile::tempdir().unwrap();
    let scratch = TempOutput::scratch_dir(&root.path().join("archive.pqkf")).unwrap();
    let inherited = scratch.path().join("inherited");
    std::fs::create_dir(&inherited).unwrap();
    assert!(crate::io::output::create_dir(scratch.path(), ["inherited", "sub"].into_iter()).is_err());
    assert!(!inherited.join("sub").exists());
    let temp = scratch.path().to_path_buf();
    drop(scratch);
    assert!(!temp.exists());
}
