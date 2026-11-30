//! DE: Tatsächliche Ausgabevorfahren und native Ordnersemantik prüfen.
//! EN: Check actual output ancestors and native directory semantics.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::locked_owner_test_support::{isolated_test, locked};

fn physical(state: &State<'_>) {
    locked(state);
    locked(&state.iterator);
    locked(&state.current);
    locked(&state.paths);
    locked(&state.index);
    let paths = state.paths.as_ref().unwrap().expose();
    locked(paths);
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
        let address = paths.as_ptr().addr();
        assert!(query.get_mut().is_locked(address).unwrap());
        assert!(
            query
                .get_mut()
                .is_locked(address + size_of_val(paths) - 1)
                .unwrap()
        );
    }
}

#[test]
fn actual_ancestor_record_and_all_slots_are_locked_before_creation() {
    let path = Path::new("public parent/öffentlicher Name/leaf");
    let mut state = prepared(path).unwrap();
    physical(state.get());
    let address = std::ptr::from_ref(state.get());
    let moved = Box::new(state);
    assert!(std::ptr::eq(address, std::ptr::from_ref(moved.get())));
    physical(moved.get());
    assert!(
        moved
            .get()
            .paths
            .as_ref()
            .unwrap()
            .expose()
            .iter()
            .map(|value| value.0.unwrap())
            .eq(path.ancestors())
    );
    state = *moved;
    state.get_mut().zeroize();
    locked(state.get());
    assert!(state.get().iterator.is_none());
    assert!(state.get().current.is_none());
    assert!(state.get().paths.is_none());
    assert_eq!(state.get().index, 0);
}

#[test]
fn recursive_native_creation_preserves_existing_and_non_directory_errors() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("öffentlicher Ordner/child/leaf");
    create_all(&path).unwrap();
    create_all(&path).unwrap();
    assert!(path.is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o700);
    }
    let file = root.path().join("public file");
    std::fs::write(&file, b"public fixture").unwrap();
    assert!(create_all(&file).is_err());
    assert!(create_all(&file.join("child")).is_err());
    assert_eq!(std::fs::read(&file).unwrap(), b"public fixture");
    create_all(Path::new("")).unwrap();
}

#[cfg(unix)]
#[test]
fn existing_directory_links_and_parent_components_keep_std_semantics() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("public target");
    std::fs::create_dir(&target).unwrap();
    let link = root.path().join("public link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    create_all(&link.join("child/../sibling")).unwrap();
    assert!(target.join("child").is_dir());
    assert!(target.join("sibling").is_dir());
    assert!(link.symlink_metadata().unwrap().is_symlink());
}

#[test]
fn recursive_output_unwind_restores_exact_kernel_baseline() {
    isolated_test(
        "files::output_directory::tests::cleanup_child",
        "PQKEEP_MKDIR_CLEANUP",
    );
}

#[test]
#[ignore = "DE/EN: Eigenes begrenztes Kind / own bounded child"]
fn cleanup_child() {
    assert_eq!(std::env::var("PQKEEP_MKDIR_CLEANUP").unwrap(), "1");
    drop(prepared(Path::new("public warmup/leaf")).unwrap());
    let before = crate::hardening::memlock::stats().locked_pages;
    assert!(
        std::panic::catch_unwind(|| {
            let state = prepared(Path::new("public unwind/leaf")).unwrap();
            physical(state.get());
            std::panic::resume_unwind(Box::new(()));
        })
        .is_err()
    );
    assert_eq!(crate::hardening::memlock::stats().locked_pages, before);
}

#[cfg(target_os = "linux")]
#[test]
fn recursive_output_denial_preserves_parent_budget() {
    use rustix::process::{Resource, getrlimit};
    let before = getrlimit(Resource::Memlock);
    isolated_test(
        "files::output_directory::tests::denial_child",
        "PQKEEP_MKDIR_DENIAL",
    );
    assert_eq!(getrlimit(Resource::Memlock), before);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "DE/EN: Eigenes begrenztes Kind / own bounded child"]
fn denial_child() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    assert_eq!(std::env::var("PQKEEP_MKDIR_DENIAL").unwrap(), "1");
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("public denied/subdirectory");
    let mut limit = getrlimit(Resource::Memlock);
    limit.current = Some(0);
    setrlimit(Resource::Memlock, limit).unwrap();
    let mut retained = Vec::with_capacity(4096);
    let mut denied = false;
    for _ in 0..4096 {
        match prepared(&path) {
            Ok(value) => retained.push(value),
            Err(error) => {
                assert_eq!(error, Error::MemoryLock);
                denied = true;
                break;
            }
        }
    }
    assert!(denied);
    assert!(matches!(create_all(&path), Err(Error::MemoryLock)));
    assert!(!root.path().join("public denied").exists());
}
