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

#[test]
fn private_creator_preserves_long_path_support() {
    let root = tempfile::tempdir().unwrap();
    let mut parent = root.path().to_path_buf();
    for _ in 0..4 {
        parent.push("x".repeat(70));
        std::fs::create_dir(&parent).unwrap();
    }
    let ordinary = parent.join("ordinary.tmp");
    File::create(&ordinary).unwrap();
    assert!(ordinary.as_os_str().len() > 260);

    let private = parent.join("private.tmp");
    let file = create_unchecked(&private).unwrap();
    assert!(exact_private_acl(&file).unwrap());
    drop(file);
    assert!(is_private_own(&File::open(&private).unwrap()).unwrap());
}

#[test]
fn verbatim_path_keeps_unc_and_existing_verbatim_paths() {
    let unc = Path::new(r"\\server\share\folder\secret.tmp");
    assert_eq!(
        verbatim_path(unc).unwrap(),
        Path::new(r"\\?\UNC\server\share\folder\secret.tmp")
    );
    let already = Path::new(r"\\?\C:\folder\secret.tmp");
    assert_eq!(verbatim_path(already).unwrap(), already);
}

// DE: Die Freigabe gilt nur für Dateisysteme ohne ACLs; eine abweichende NTFS-ACL bleibt immer abgelehnt und
// verweist nicht auf die Freigabe. EN: The opt-in covers only file systems without ACLs; a mismatching NTFS ACL
// is always refused and does not point to the opt-in.
#[test]
fn opt_in_covers_only_file_systems_without_acls() {
    fn unprotected(error: &io::Error) -> bool {
        matches!(error.get_ref(), Some(cause) if cause.is::<UnprotectedTarget>())
    }
    assert!(decide(&Protection::Private, false).is_ok());
    assert!(decide(&Protection::NoAcls, true).is_ok());
    assert!(unprotected(
        &decide(&Protection::NoAcls, false).unwrap_err()
    ));
    for allow in [false, true] {
        let error = decide(&Protection::Mismatch, allow).expect_err("mismatching ACL accepted");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            !unprotected(&error),
            "mismatching ACL must not suggest the opt-in"
        );
    }
}
