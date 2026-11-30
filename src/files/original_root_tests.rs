//! DE: Originalnamen-Retention, echte Sperre und begrenzte Fehlerpfade.
//! EN: Original-name retention, actual locks and bounded failure paths.
#![allow(clippy::unwrap_used)]
use super::*;
use crate::locked_owner_test_support::{isolated_test, locked};

fn populated() -> Root {
    let mut root = Root::empty().unwrap();
    root.observe("public root ä", false).unwrap();
    root
}

fn physical(root: &Root) {
    let state = root.0.get();
    locked(state);
    locked(&state.name);
    locked(&state.present);
    state.name.assert_owner_locked();
    #[cfg(windows)]
    {
        let mut query =
            SecretState::new(pqkeep_platform::memory_fixture::MemoryLockQuery::empty()).unwrap();
        let start = std::ptr::from_ref(state).addr();
        assert!(query.get_mut().is_locked(start).unwrap());
        assert!(
            query
                .get_mut()
                .is_locked(start + size_of_val(state) - 1)
                .unwrap()
        );
    }
}

#[test]
fn actual_original_name_record_prelocks_presence_and_payload_through_move_and_wipe() {
    let empty = Root::empty().unwrap();
    physical(&empty);
    assert_eq!(empty.name(), Err(invalid()));
    let root = populated();
    let address = std::ptr::from_ref(root.0.get());
    let mut moved = Box::new(root);
    assert!(std::ptr::eq(address, std::ptr::from_ref(moved.0.get())));
    physical(&moved);
    assert_eq!(moved.name().unwrap(), "public root ä");
    moved.0.get_mut().zeroize();
    physical(&moved);
    assert_eq!(moved.name(), Err(invalid()));
    assert_eq!(moved.0.get().name.expose().unwrap(), "");
}

#[test]
fn original_name_structure_accepts_only_one_top_level_directory_without_mutation_on_error() {
    let mut root = Root::empty().unwrap();
    for (path, file) in [("a", true), ("a/b", false)] {
        assert_eq!(root.observe(path, file), Err(invalid()));
        assert_eq!(root.name(), Err(invalid()));
    }
    root.observe("a", false).unwrap();
    for (path, file) in [("a/b", true), ("a/ä/c", false)] {
        root.observe(path, file).unwrap();
    }
    for path in ["a", "b", "ab/c"] {
        assert_eq!(root.observe(path, false), Err(invalid()));
        assert_eq!(root.name().unwrap(), "a");
        physical(&root);
    }
}

#[test]
fn actual_original_name_unwind_and_cleanup_run_in_a_bounded_own_child() {
    isolated_test(
        "files::original::root::tests::root_cleanup_child",
        "PQKEEP_ORIGINAL_ROOT_CLEANUP_CHILD",
    );
}

#[test]
#[ignore = "DE/EN: Nur eigenes begrenztes Kind / bounded own child only"]
fn root_cleanup_child() {
    assert_eq!(
        std::env::var("PQKEEP_ORIGINAL_ROOT_CLEANUP_CHILD").unwrap(),
        "1"
    );
    drop(populated());
    let baseline = snapshot();
    assert!(
        std::panic::catch_unwind(|| {
            let root = populated();
            physical(&root);
            std::panic::resume_unwind(Box::new(()));
        })
        .is_err()
    );
    assert_eq!(snapshot(), baseline);
}

fn snapshot() -> (usize, usize) {
    let pages = crate::hardening::memlock::stats().locked_pages;
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let bytes = status
            .lines()
            .find_map(|line| line.strip_prefix("VmLck:"))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<usize>()
            .unwrap()
            * 1024;
        (pages, bytes)
    }
    #[cfg(not(target_os = "linux"))]
    {
        (pages, 0)
    }
}

#[cfg(target_os = "linux")]
#[test]
fn original_name_factory_denial_precedes_archive_ingress_and_preserves_parent_limit() {
    use rustix::process::{Resource, getrlimit};
    let before = getrlimit(Resource::Memlock);
    isolated_test(
        "files::original::root::tests::root_denial_child",
        "PQKEEP_ORIGINAL_ROOT_DENIAL_CHILD",
    );
    assert_eq!(getrlimit(Resource::Memlock), before);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "DE/EN: Nur eigenes begrenztes Kind / bounded own child only"]
fn root_denial_child() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    assert_eq!(
        std::env::var("PQKEEP_ORIGINAL_ROOT_DENIAL_CHILD").unwrap(),
        "1"
    );
    let original = populated();
    let passphrase =
        crate::security::generator::generate(&crate::security::generator::Options::default())
            .unwrap();
    let mut retained = Vec::with_capacity(4096);
    let baseline = snapshot();
    let mut limit = getrlimit(Resource::Memlock);
    limit.current = Some(0);
    setrlimit(Resource::Memlock, limit).unwrap();
    let mut denied = false;
    for _ in 0..4096 {
        match Root::empty() {
            Ok(root) => retained.push(root),
            Err(error) => {
                assert_eq!(error, Error::MemoryLock);
                denied = true;
                break;
            }
        }
    }
    assert!(denied);
    refusal_before_choice(&passphrase);
    assert_eq!(original.name().unwrap(), "public root ä");
    physical(&original);
    drop(retained);
    assert_eq!(snapshot(), baseline);
}

#[cfg(target_os = "linux")]
fn refusal_before_choice(passphrase: &crate::security::StrongPassphrase) {
    use std::{cell::Cell, path::Path};
    let calls = Cell::new(0);
    let choose = |_: &Path| {
        calls.set(calls.get() + 1);
        Ok(None)
    };
    let unlock = crate::files::Unlock::Passphrase(passphrase.as_ref());
    let result =
        super::super::decrypt_original(Path::new(""), Path::new(""), &unlock, None, &choose);
    assert!(matches!(result, Err(Error::MemoryLock)));
    assert_eq!(calls.get(), 0);
}
