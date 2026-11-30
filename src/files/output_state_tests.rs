//! DE: Tatsächlichen Ausgabeowner vor/nach Dateierzeugung und bei Unwind prüfen.
//! EN: Check the actual output owner before/after creation and during unwind.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::locked_owner_test_support::{isolated_test, locked};

fn physical(output: &TempOutput) {
    let state = output.0.get();
    locked(state);
    locked(&state.temp);
    locked(state.temp.expose().as_os_str().as_encoded_bytes());
    locked(&state.target);
    locked(state.target.expose().as_os_str().as_encoded_bytes());
    locked(&state.guard);
    locked(&state.pending_identity);
    locked(&state.is_dir);
    locked(&state.published);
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
fn actual_output_owner_is_locked_before_and_after_private_fill_and_creation() {
    let output = TempOutput::empty().unwrap();
    physical(&output);
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("public target");
    let output = TempOutput::prepared(&target, &target, false).unwrap();
    physical(&output);
    assert!(!target.exists());
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    drop(output);
    let (output, file) = TempOutput::file(&target).unwrap();
    physical(&output);
    assert!(!output.published);
    assert!(!target.exists());
    let address = std::ptr::from_ref(output.0.get());
    let moved = Box::new(output);
    assert!(std::ptr::eq(address, std::ptr::from_ref(moved.0.get())));
    physical(&moved);
    drop(file);
    drop(moved);
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}

#[test]
fn actual_output_unwind_reclaims_own_file_and_locked_records() {
    isolated_test(
        "files::output::tests::cleanup_child",
        "PQKEEP_OUTPUT_OWNER_CLEANUP",
    );
}

#[test]
#[ignore = "DE/EN: Eigenes begrenztes Kind / own bounded child"]
fn cleanup_child() {
    assert_eq!(std::env::var("PQKEEP_OUTPUT_OWNER_CLEANUP").unwrap(), "1");
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("public output");
    drop(TempOutput::file(&target).unwrap());
    let baseline = crate::hardening::memlock::stats().locked_pages;
    assert!(
        std::panic::catch_unwind(|| {
            let (output, file) = TempOutput::file(&target).unwrap();
            physical(&output);
            drop(file);
            std::panic::resume_unwind(Box::new(()));
        })
        .is_err()
    );
    assert!(!target.exists());
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    assert_eq!(crate::hardening::memlock::stats().locked_pages, baseline);
}

#[cfg(target_os = "linux")]
#[test]
fn actual_output_denial_leaves_filesystem_and_parent_budget_unchanged() {
    use rustix::process::{Resource, getrlimit};
    let before = getrlimit(Resource::Memlock);
    isolated_test(
        "files::output::tests::denial_child",
        "PQKEEP_OUTPUT_OWNER_DENIAL",
    );
    assert_eq!(getrlimit(Resource::Memlock), before);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "DE/EN: Eigenes begrenztes Kind / own bounded child"]
fn denial_child() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    assert_eq!(std::env::var("PQKEEP_OUTPUT_OWNER_DENIAL").unwrap(), "1");
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("public denied output");
    let mut limit = getrlimit(Resource::Memlock);
    limit.current = Some(0);
    setrlimit(Resource::Memlock, limit).unwrap();
    let mut retained = Vec::with_capacity(4096);
    let mut denied = false;
    for _ in 0..4096 {
        match TempOutput::prepared(&target, &target, false) {
            Ok(value) => retained.push(value),
            Err(error) => {
                assert_eq!(error, Error::MemoryLock);
                denied = true;
                break;
            }
        }
    }
    assert!(denied);
    assert!(matches!(TempOutput::file(&target), Err(Error::MemoryLock)));
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}
