//! DE: Tatsaechliche Originalziel-Slots vor/nach Callback, Move und Wipe pruefen.
//! EN: Check actual original-target slots before/after callback, move and wipe.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::locked_owner_test_support::{isolated_test, locked};
use std::cell::Cell;

fn physical(targets: &Targets<'_>) {
    record(targets.0.get());
}

pub(super) fn record(state: &State<'_>) {
    locked(state);
    locked(&state.choose);
    for slot in [
        &state.source,
        &state.directory,
        &state.leaf,
        &state.base,
        &state.proposed,
        &state.selected,
    ] {
        locked(slot);
        if let Some(path) = slot {
            locked(path.expose().as_os_str().as_encoded_bytes());
        }
    }
    #[cfg(windows)]
    windows_record(state);
}

#[cfg(windows)]
fn windows_record(state: &State<'_>) {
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
    for path in [
        &state.source,
        &state.directory,
        &state.leaf,
        &state.base,
        &state.proposed,
        &state.selected,
    ]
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
fn actual_source_proposal_and_selected_records_stay_locked_across_move_and_wipe() {
    let choose = |path: &Path| ConfidentialPath::from_path(path).map(Some);
    let mut targets = Targets::empty().unwrap();
    physical(&targets);
    targets
        .prepare(
            Path::new("public/source.pqkf"),
            Path::new("public/output"),
            &choose,
        )
        .unwrap();
    physical(&targets);
    assert_eq!(
        targets.base().unwrap(),
        Path::new("public/output/source.pqkf")
    );
    let address = std::ptr::from_ref(targets.0.get());
    let mut moved = Box::new(targets);
    assert!(std::ptr::eq(address, std::ptr::from_ref(moved.0.get())));
    let selected = moved.pick("private-original.txt").unwrap();
    assert_eq!(
        selected.expose(),
        Path::new("public/output/private-original.txt")
    );
    locked(selected.expose().as_os_str().as_encoded_bytes());
    physical(&moved);
    moved.0.get_mut().zeroize();
    physical(&moved);
    assert!(moved.0.get().source.is_none() && moved.0.get().choose.is_none());
    assert_eq!(
        selected.expose(),
        Path::new("public/output/private-original.txt")
    );
    locked(selected.expose().as_os_str().as_encoded_bytes());
}

#[test]
fn callback_error_is_not_turned_into_success_absence_or_an_unprotected_fallback() {
    let calls = Cell::new(0);
    let choose = |_: &Path| {
        calls.set(calls.get() + 1);
        Err(Error::MemoryLock)
    };
    let mut targets = Targets::empty().unwrap();
    targets
        .prepare(
            Path::new("public/source.pqkf"),
            Path::new("public/output"),
            &choose,
        )
        .unwrap();
    assert!(matches!(
        targets.pick("original.txt"),
        Err(Error::MemoryLock)
    ));
    assert_eq!(calls.get(), 1);
    physical(&targets);
    assert!(targets.0.get().selected.is_none());
}

#[test]
fn active_original_proposal_unwind_releases_actual_kernel_locks() {
    isolated_test(
        "files::original::targets::tests::cleanup_child",
        "PQKEEP_ORIGINAL_TARGET_CLEANUP",
    );
}

#[test]
#[ignore = "DE/EN: Eigenes begrenztes Kind / own bounded child"]
fn cleanup_child() {
    assert_eq!(
        std::env::var("PQKEEP_ORIGINAL_TARGET_CLEANUP").unwrap(),
        "1"
    );
    let choose = |path: &Path| {
        locked(path.as_os_str().as_encoded_bytes());
        std::panic::resume_unwind(Box::new(()));
    };
    let mut warmup = Targets::empty().unwrap();
    warmup
        .prepare(Path::new("source.pqkf"), Path::new("output"), &choose)
        .unwrap();
    drop(warmup);
    let before = crate::hardening::memlock::stats().locked_pages;
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut targets = Targets::empty().unwrap();
            targets
                .prepare(Path::new("source.pqkf"), Path::new("output"), &choose)
                .unwrap();
            physical(&targets);
            let _ = targets.pick("original.txt");
        }))
        .is_err()
    );
    assert_eq!(crate::hardening::memlock::stats().locked_pages, before);
}
