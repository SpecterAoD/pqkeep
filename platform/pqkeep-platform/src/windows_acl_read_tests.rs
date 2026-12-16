//! DE: #129: Echte Windows-ACLs am Handle; `icacls` ändert sie unabhängig vom geprüften Code.
//! EN: #129: real Windows ACLs on the handle; `icacls` changes them independently of the code under test.

use super::file_access;
use crate::acl_policy::FileAccess;
use crate::create_private_file;
use std::fs::File;
use std::path::Path;
use std::process::Command;

fn icacls(path: &Path, args: &[&str]) {
    let out = Command::new("icacls")
        .arg(path)
        .args(args)
        .output()
        .expect("icacls");
    assert!(out.status.success(), "icacls {args:?} failed");
}

fn access(path: &Path) -> FileAccess {
    file_access(&File::open(path).expect("open")).expect("query")
}

#[test]
fn private_file_and_inherited_profile_acl_are_private() {
    let root = tempfile::tempdir().expect("tempdir");
    let private = root.path().join("private");
    drop(create_private_file(&private, false).expect("create"));
    assert!(access(&private).private());
    // DE: Normale Datei im Profil-Temp erbt Konto, SYSTEM, Administratoren. EN: Inherits own, SYSTEM, Admins.
    let ordinary = root.path().join("ordinary");
    File::create(&ordinary).expect("create");
    assert!(access(&ordinary).private(), "{:?}", access(&ordinary));
}

#[test]
fn grants_to_other_groups_are_reported() {
    let root = tempfile::tempdir().expect("tempdir");
    let cases = [
        ("*S-1-1-0:(R)", true, false),
        ("*S-1-5-32-545:(R)", true, false),
        ("*S-1-5-11:(W)", false, true),
        ("*S-1-5-32-545:(M)", true, true),
        ("*S-1-1-0:(F)", true, true),
    ];
    for (index, (grant, read, write)) in cases.into_iter().enumerate() {
        let path = root.path().join(format!("f{index}"));
        drop(create_private_file(&path, false).expect("create"));
        icacls(&path, &["/grant", grant]);
        let found = access(&path);
        assert_eq!(
            (found.others_read, found.others_write),
            (read, write),
            "{grant}"
        );
        assert!(!found.foreign_owner, "{grant}");
    }
}

#[test]
fn foreign_owner_is_reported_and_trusted_owners_are_not() {
    let root = tempfile::tempdir().expect("tempdir");
    // DE: /setowner braucht SeRestorePrivilege (Admin, CI-Runner). EN: Needs SeRestorePrivilege.
    for (owner, foreign) in [
        ("*S-1-5-32-545", true),
        ("*S-1-5-18", false),
        ("*S-1-5-32-544", false),
    ] {
        // DE: Geerbte ACL nennt das eigene Konto ausdrücklich; die private ACL (OWNER RIGHTS) nicht.
        // EN: The inherited ACL names the own account explicitly; the private ACL (OWNER RIGHTS) does not.
        let path = root.path().join(owner.trim_start_matches('*'));
        File::create(&path).expect("create");
        icacls(&path, &["/setowner", owner]);
        assert_eq!(access(&path).foreign_owner, foreign, "{owner}");
    }
}

#[test]
fn removed_grant_leaves_the_file_private() {
    let root = tempfile::tempdir().expect("tempdir");
    let path = root.path().join("copied");
    File::create(&path).expect("create");
    icacls(&path, &["/inheritance:d", "/grant", "*S-1-1-0:(R)"]);
    assert!(access(&path).others_read);
    icacls(&path, &["/remove:g", "*S-1-1-0"]);
    assert!(access(&path).private(), "{:?}", access(&path));
}
