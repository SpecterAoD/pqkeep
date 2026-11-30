//! DE: Auswahl prueft echte Kollisionen, Links und Sperrverweigerung ohne Mutation.
//! EN: Selection checks actual collisions, links and lock refusal without mutation.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::locked_owner_test_support::{isolated_test, locked};

pub(super) fn physical(state: &State) {
    locked(state);
    locked(&state.number);
    for slot in [&state.source, &state.parent, &state.leaf, &state.candidate] {
        locked(slot);
        if let Some(path) = slot {
            locked(path.expose().as_os_str().as_encoded_bytes());
        }
    }
    #[cfg(windows)]
    windows_record(state);
}

#[cfg(windows)]
fn windows_record(state: &State) {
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
    for path in [&state.source, &state.parent, &state.leaf, &state.candidate]
        .into_iter()
        .flatten()
    {
        let bytes = path.expose().as_os_str().as_encoded_bytes();
        if !bytes.is_empty() {
            let address = bytes.as_ptr().addr();
            assert!(query.get_mut().is_locked(address).unwrap());
            assert!(
                query
                    .get_mut()
                    .is_locked(address + bytes.len() - 1)
                    .unwrap()
            );
        }
    }
}

#[test]
fn actual_free_target_selection_preserves_extensions_and_all_occupied_targets() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("public.pdf.pqkf");
    let selected = choose_free_target(&source).unwrap().unwrap();
    assert_eq!(selected.expose(), source);
    std::fs::write(&source, b"public existing").unwrap();
    let second = root.path().join("public (2).pdf.pqkf");
    assert_eq!(
        choose_free_target(&source).unwrap().unwrap().expose(),
        second
    );
    for number in 2..100 {
        std::fs::write(
            root.path().join(reference_name(number)),
            b"public collision",
        )
        .unwrap();
    }
    assert!(choose_free_target(&source).unwrap().is_none());
    assert_eq!(std::fs::read(&source).unwrap(), b"public existing");
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 99);
}

fn reference_name(number: u32) -> String {
    format!("public ({number}).pdf.pqkf")
}

#[test]
fn selected_target_unwind_releases_its_actual_kernel_locks() {
    isolated_test(
        "files::target_selection::tests::cleanup_child",
        "PQKEEP_SELECTED_TARGET_CLEANUP",
    );
}

#[test]
#[ignore = "DE/EN: Eigenes begrenztes Kind / own bounded child"]
fn cleanup_child() {
    assert_eq!(
        std::env::var("PQKEEP_SELECTED_TARGET_CLEANUP").unwrap(),
        "1"
    );
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("public.txt");
    std::fs::write(&source, b"public existing").unwrap();
    drop(choose_free_target(&source).unwrap());
    let before = crate::hardening::memlock::stats().locked_pages;
    assert!(
        std::panic::catch_unwind(|| {
            let selected = choose_free_target(&source).unwrap().unwrap();
            locked(selected.expose().as_os_str().as_encoded_bytes());
            std::panic::resume_unwind(Box::new(()));
        })
        .is_err()
    );
    assert_eq!(crate::hardening::memlock::stats().locked_pages, before);
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
}

#[cfg(unix)]
#[test]
fn dangling_link_counts_as_occupied_and_is_never_followed_or_replaced() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("public.txt");
    let absent = root.path().join("absent");
    std::os::unix::fs::symlink(&absent, &target).unwrap();
    let selected = choose_free_target(&target).unwrap().unwrap();
    assert_eq!(selected.expose(), root.path().join("public (2).txt"));
    assert!(target.is_symlink());
    assert!(!absent.exists() && !selected.expose().exists());
}

#[cfg(target_os = "linux")]
#[test]
fn target_selection_actual_lock_denial_preserves_existing_data_and_parent_limit() {
    use rustix::process::{Resource, getrlimit};
    let before = getrlimit(Resource::Memlock);
    isolated_test(
        "files::target_selection::tests::denial_child",
        "PQKEEP_TARGET_SELECTION_DENIAL",
    );
    assert_eq!(getrlimit(Resource::Memlock), before);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "DE/EN: Eigenes begrenztes Kind / own bounded child"]
fn denial_child() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    assert_eq!(
        std::env::var("PQKEEP_TARGET_SELECTION_DENIAL").unwrap(),
        "1"
    );
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("public.txt");
    std::fs::write(&source, b"public existing").unwrap();
    drop(choose_free_target(&source).unwrap());
    let mut limit = getrlimit(Resource::Memlock);
    limit.current = Some(0);
    setrlimit(Resource::Memlock, limit).unwrap();
    let mut retained = Vec::with_capacity(4096);
    let mut denied = false;
    for _ in 0..4096 {
        match choose_free_target(&source) {
            Ok(selected) => {
                assert!(selected.is_some());
                if let Some(path) = selected {
                    retained.push(path);
                }
            }
            Err(error) => {
                assert_eq!(error, Error::MemoryLock);
                denied = true;
                break;
            }
        }
    }
    assert!(denied);
    assert_eq!(std::fs::read(&source).unwrap(), b"public existing");
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
}
