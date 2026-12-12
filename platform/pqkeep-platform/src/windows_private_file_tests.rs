//! DE: Native Prüfung der #412-Datei-ACL und exklusiven Daten-Handles.
//! EN: Native checks for the #412 file ACL and exclusive data handles.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use std::fs::OpenOptions;

#[test]
fn private_creator_rejects_inheritance_and_concurrent_data_access() {
    let root = tempfile::tempdir().unwrap();
    let ordinary = root.path().join("ordinary");
    File::create(&ordinary).unwrap();
    assert!(!exact_private_acl(&File::open(&ordinary).unwrap()).unwrap());

    let path = root.path().join("geheim-🔐.tmp");
    let file = create_private_file(&path, false).unwrap();
    assert!(persistent_acls(&file).unwrap());
    assert!(is_private_own(&file).unwrap());
    assert!(exact_private_acl(&file).unwrap());
    assert!(OpenOptions::new().read(true).open(&path).is_err());
    assert!(OpenOptions::new().write(true).open(&path).is_err());
    drop(file);
    assert!(exact_private_acl(&File::open(&path).unwrap()).unwrap());
    assert_eq!(
        create_private_file(&path, false).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
}
