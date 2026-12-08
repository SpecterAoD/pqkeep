//! DE: #338: Schlüsseldateien in fremd beschreibbaren Ordnern (Linux). Benannte Zwischendatei und
//! Ersetzen laufen über Namen – dort wird vor dem Anlegen abgelehnt, nichts verändert.
//! EN: #338: key files in foreign-writable directories (Linux). Named staging and replacing work by
//! name – there the operation is refused before anything is created, nothing changes.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::{Overwrite, save};
use crate::Error;
use crate::fault_fixture_tests::Keys;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn shared_refusal(result: &crate::Result<()>) {
    assert_eq!(
        *result,
        Err(Error::InvalidInput {
            field: "shared_directory"
        })
    );
}

#[test]
fn race_338_new_key_in_world_writable_directory_is_refused_without_trace() {
    let root = tempfile::tempdir().unwrap();
    chmod(root.path(), 0o777);
    let keys = Keys::new(false);
    shared_refusal(&save(
        &keys.old,
        &root.path().join("key.json"),
        Overwrite::No,
    ));
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
}

#[test]
fn race_338_replacing_a_key_in_world_writable_directory_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let keys = Keys::new(false);
    let target = root.path().join("key.json");
    save(&keys.old, &target, Overwrite::No).unwrap();
    let before = fs::read(&target).unwrap();
    chmod(root.path(), 0o777);
    shared_refusal(&save(&keys.new, &target, Overwrite::Yes));
    assert_eq!(fs::read(&target).unwrap(), before);
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
}

#[test]
fn race_338_sticky_world_writable_directory_stays_usable() {
    let root = tempfile::tempdir().unwrap();
    chmod(root.path(), 0o1777);
    let keys = Keys::new(false);
    save(&keys.old, &root.path().join("key.json"), Overwrite::No).unwrap();
}

#[test]
fn race_338_own_group_writable_directory_follows_the_private_group() {
    // DE: umask 0002 – Regression von #432. EN: umask 0002 – regression of #432.
    let root = tempfile::tempdir().unwrap();
    chmod(root.path(), 0o775);
    let keys = Keys::new(false);
    let result = save(&keys.old, &root.path().join("key.json"), Overwrite::No);
    if pqkeep_platform::own_group_is_private().unwrap() {
        result.unwrap();
    } else {
        shared_refusal(&result);
    }
}

/// DE: Rohe POSIX-ACL: Eigentümer rwx, Konto 65534 rwx, Gruppe r-x, Maske rwx, andere r-x.
/// EN: Raw POSIX ACL: owner rwx, account 65534 rwx, group r-x, mask rwx, others r-x.
fn acl_granting_another_account_write() -> Vec<u8> {
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in [
        (0x01u16, 7u16, u32::MAX),
        (0x02, 7, 65534),
        (0x04, 5, u32::MAX),
        (0x10, 7, u32::MAX),
        (0x20, 5, u32::MAX),
    ] {
        acl.extend_from_slice(&tag.to_le_bytes());
        acl.extend_from_slice(&perm.to_le_bytes());
        acl.extend_from_slice(&id.to_le_bytes());
    }
    acl
}

fn set_acl(dir: &Path) {
    rustix::fs::setxattr(
        dir,
        "system.posix_acl_access",
        &acl_granting_another_account_write(),
        rustix::fs::XattrFlags::empty(),
    )
    .expect("file system for tests must support POSIX ACLs");
}

#[test]
fn race_338_acl_is_detected_regardless_of_the_runner_group() {
    // DE: Deterministisch: „private Gruppe“ wird vorgegeben, ACL und Rechte am echten Ordner gemessen.
    // EN: Deterministic: "private group" is given, ACL and mode are measured on the real directory.
    use crate::fs_policy::{Me, facts_of, foreign_writable};
    let root = tempfile::tempdir().unwrap();
    chmod(root.path(), 0o775);
    let plain = facts_of(root.path()).unwrap();
    let me = Me {
        uid: plain.owner,
        gid: plain.group,
        group_private: true,
    };
    assert!(!plain.acl && !foreign_writable(plain, me));
    set_acl(root.path());
    let with_acl = facts_of(root.path()).unwrap();
    assert!(with_acl.acl && foreign_writable(with_acl, me));
}

#[test]
fn race_338_acl_write_for_another_account_is_foreign_writable() {
    let root = tempfile::tempdir().unwrap();
    chmod(root.path(), 0o775);
    set_acl(root.path());
    let keys = Keys::new(false);
    shared_refusal(&save(
        &keys.old,
        &root.path().join("key.json"),
        Overwrite::No,
    ));
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
}
