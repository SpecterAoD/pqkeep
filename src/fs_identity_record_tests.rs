//! DE: Reale Identitaeten im gesperrten SDK-Record, Verweigerung und Cleanup.
//! EN: Real identities in protected SDK records, refusal and cleanup.
#![allow(clippy::unwrap_used)]

use super::*;
#[cfg(target_os = "linux")]
use crate::Error;
use crate::locked_owner_test_support::{isolated_test, locked};
use zeroize::Zeroize;

fn physical(identity: &Identity) {
    let state = identity.0.get();
    locked(state);
    #[cfg(windows)]
    {
        let mut query =
            SecretState::new(pqkeep_platform::memory_fixture::MemoryLockQuery::empty()).unwrap();
        let address = std::ptr::from_ref(state).addr();
        assert!(query.get_mut().is_locked(address).unwrap());
        assert!(
            query
                .get_mut()
                .is_locked(address + size_of_val(state) - 1)
                .unwrap()
        );
    }
}

#[test]
fn actual_sdk_identity_is_locked_before_capture_and_survives_owner_moves() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("public identity fixture");
    std::fs::write(&source, b"public fixture").unwrap();
    let file = File::open(&source).unwrap();
    let mut identity = Identity::empty().unwrap();
    physical(&identity);
    assert!(!identity.matches(&identity));
    identity.capture_file(&file).unwrap();
    physical(&identity);
    let by_path = Identity::at(&source).unwrap();
    physical(&by_path);
    assert!(identity.matches(&by_path));
    let address = std::ptr::from_ref(identity.0.get());
    let mut moved = Box::new(identity);
    assert!(std::ptr::eq(address, std::ptr::from_ref(moved.0.get())));
    physical(&moved);
    assert!(moved.matches(&by_path));
    assert_eq!(format!("{moved:?}"), "Identity([REDACTED])");
    moved.0.get_mut().zeroize();
    physical(&moved);
    assert!(!moved.matches(&by_path));
}

#[test]
fn actual_identity_tracks_own_handle_and_links_without_equating_foreign_files() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("public source");
    let other = root.path().join("public foreign");
    let link = root.path().join("public hardlink");
    std::fs::write(&source, b"same public contents").unwrap();
    std::fs::write(&other, b"same public contents").unwrap();
    let file = File::open(&source).unwrap();
    let identity = Identity::of(&file).unwrap();
    std::fs::hard_link(&source, &link).unwrap();
    assert!(identity.matches(&Identity::at(&link).unwrap()));
    assert!(!identity.matches(&Identity::at(&other).unwrap()));
    assert!(!crate::fs_identity::is_own(&other, &identity).unwrap());
    assert!(!crate::fs_identity::is_own(&root.path().join("missing"), &identity).unwrap());
    std::fs::remove_file(&source).unwrap();
    assert!(identity.matches(&Identity::of(&file).unwrap()));
    assert!(identity.matches(&Identity::at(&link).unwrap()));
}

#[cfg(unix)]
#[test]
fn actual_symlink_identity_does_not_follow_the_target() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("public target");
    let link = root.path().join("public symlink");
    std::fs::write(&source, b"public fixture").unwrap();
    std::os::unix::fs::symlink(&source, &link).unwrap();
    let identity = Identity::at(&source).unwrap();
    assert!(!identity.matches(&Identity::at(&link).unwrap()));
}

#[test]
fn identity_unwind_releases_actual_kernel_locks() {
    isolated_test(
        "fs_identity::record::tests::cleanup_child",
        "PQKEEP_IDENTITY_CLEANUP",
    );
}

#[test]
#[ignore = "DE/EN: Eigenes begrenztes Kind / own bounded child"]
fn cleanup_child() {
    assert_eq!(std::env::var("PQKEEP_IDENTITY_CLEANUP").unwrap(), "1");
    let root = tempfile::tempdir().unwrap();
    let file = File::create(root.path().join("public fixture")).unwrap();
    drop(Identity::of(&file).unwrap());
    let before = crate::hardening::memlock::stats().locked_pages;
    assert!(
        std::panic::catch_unwind(|| {
            let identity = Identity::of(&file).unwrap();
            physical(&identity);
            std::panic::resume_unwind(Box::new(()));
        })
        .is_err()
    );
    assert_eq!(crate::hardening::memlock::stats().locked_pages, before);
}

#[cfg(target_os = "linux")]
#[test]
fn actual_identity_denial_is_not_reported_as_a_foreign_or_missing_file() {
    use rustix::process::{Resource, getrlimit};
    let before = getrlimit(Resource::Memlock);
    isolated_test(
        "fs_identity::record::tests::denial_child",
        "PQKEEP_IDENTITY_DENIAL",
    );
    assert_eq!(getrlimit(Resource::Memlock), before);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "DE/EN: Eigenes begrenztes Kind / own bounded child"]
fn denial_child() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    assert_eq!(std::env::var("PQKEEP_IDENTITY_DENIAL").unwrap(), "1");
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("public fixture");
    let file = File::create(&path).unwrap();
    let original = Identity::of(&file).unwrap();
    let mut limit = getrlimit(Resource::Memlock);
    limit.current = Some(0);
    setrlimit(Resource::Memlock, limit).unwrap();
    let mut retained = Vec::with_capacity(4096);
    let mut denied = false;
    for _ in 0..4096 {
        match Identity::empty() {
            Ok(value) => retained.push(value),
            Err(error) => {
                assert_eq!(error, Error::MemoryLock);
                denied = true;
                break;
            }
        }
    }
    assert!(denied);
    assert!(matches!(Identity::of(&file), Err(Error::MemoryLock)));
    assert!(matches!(
        crate::fs_identity::is_own(&path, &original),
        Err(Error::MemoryLock)
    ));
    assert!(matches!(
        crate::fs_identity::verify(&path, &original),
        Err(Error::MemoryLock)
    ));
    physical(&original);
    assert!(path.is_file());
}
