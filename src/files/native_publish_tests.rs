//! DE: Echte Link-/Rename-/Unlink-Operationen und Verweigerung vor Mutation.
//! EN: Actual link/rename/unlink operations and refusal before mutation.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::locked_owner_test_support::isolated_test;

#[test]
fn native_publication_preserves_existing_targets_and_renames_only_as_requested() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("public source");
    let target = root.path().join("public target");
    std::fs::write(&source, b"own fixture").unwrap();
    std::fs::write(&target, b"foreign fixture").unwrap();
    assert_eq!(
        rename(&source, &target, false),
        Err(Error::Io(std::io::ErrorKind::AlreadyExists))
    );
    assert_eq!(
        link(&source, &target, false),
        Err(Error::Io(std::io::ErrorKind::AlreadyExists))
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"foreign fixture");
    assert_eq!(std::fs::read(&source).unwrap(), b"own fixture");
    let linked = root.path().join("public linked");
    link(&source, &linked, false).unwrap();
    assert!(
        crate::fs_identity::Identity::at(&source)
            .unwrap()
            .matches(&crate::fs_identity::Identity::at(&linked).unwrap())
    );
    rename(&source, &target, true).unwrap();
    assert!(!source.exists());
    assert_eq!(std::fs::read(&target).unwrap(), b"own fixture");
    remove_file(&linked).unwrap();
    assert!(!linked.exists());
    sync_directory(root.path()).unwrap();
}

#[test]
fn native_link_and_unlink_preserve_the_explicit_nofollow_contract() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("public source");
    let symlink = root.path().join("public symlink");
    let alias = root.path().join("public alias");
    let followed = root.path().join("public followed");
    std::fs::write(&source, b"own fixture").unwrap();
    std::os::unix::fs::symlink(&source, &symlink).unwrap();
    link(&symlink, &alias, false).unwrap();
    assert!(std::fs::symlink_metadata(&alias).unwrap().is_symlink());
    link(&symlink, &followed, true).unwrap();
    assert!(std::fs::symlink_metadata(&followed).unwrap().is_file());
    remove_file(&alias).unwrap();
    assert_eq!(std::fs::read(&source).unwrap(), b"own fixture");
    assert!(symlink.is_symlink());
    assert!(matches!(
        rename(&source, Path::new("public\0invalid"), false),
        Err(Error::Io(std::io::ErrorKind::InvalidInput))
    ));
    assert_eq!(std::fs::read(&source).unwrap(), b"own fixture");
}

#[test]
fn actual_publication_lock_denial_preserves_files_and_parent_budget() {
    use rustix::process::{Resource, getrlimit};
    let before = getrlimit(Resource::Memlock);
    isolated_test(
        "files::native_publish::tests::denial_child",
        "PQKEEP_NATIVE_PUBLISH_DENIAL",
    );
    assert_eq!(getrlimit(Resource::Memlock), before);
}

#[test]
#[ignore = "DE/EN: Eigenes begrenztes Kind / own bounded child"]
fn denial_child() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    assert_eq!(std::env::var("PQKEEP_NATIVE_PUBLISH_DENIAL").unwrap(), "1");
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("public source");
    let target = root.path().join("public target");
    std::fs::write(&source, b"own fixture").unwrap();
    std::fs::write(&target, b"foreign fixture").unwrap();
    let mut limit = getrlimit(Resource::Memlock);
    limit.current = Some(0);
    setrlimit(Resource::Memlock, limit).unwrap();
    let mut retained = Vec::with_capacity(4096);
    let mut denied = false;
    for _ in 0..4096 {
        match NativePath::from_io_path(&source) {
            Ok(value) => retained.push(value),
            Err(error) => {
                assert_eq!(error, Error::MemoryLock);
                denied = true;
                break;
            }
        }
    }
    assert!(denied);
    assert_eq!(rename(&source, &target, true), Err(Error::MemoryLock));
    assert_eq!(link(&source, &target, false), Err(Error::MemoryLock));
    assert_eq!(remove_file(&source), Err(Error::MemoryLock));
    assert!(matches!(unnamed(root.path()), Err(Error::MemoryLock)));
    assert_eq!(sync_directory(root.path()), Err(Error::MemoryLock));
    assert_eq!(
        crate::fs_identity::link_handle(&File::open(&source).unwrap(), &target),
        Err(Error::MemoryLock)
    );
    assert_eq!(std::fs::read(&source).unwrap(), b"own fixture");
    assert_eq!(std::fs::read(&target).unwrap(), b"foreign fixture");
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 2);
}
