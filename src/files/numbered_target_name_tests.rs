//! DE: Echte gesperrte Formatrecords und bisherige Dateiendungs-/Ziffernregeln.
//! EN: Actual protected format records and existing extension/digit rules.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::locked_owner_test_support::{isolated_test, locked};

pub(super) fn physical(state: &SecretState<State<'_>>) {
    record(state.get());
}

pub(super) fn record(state: &State<'_>) {
    locked(state);
    locked(&state.stem);
    locked(&state.extension);
    locked(&state.outer);
    locked(&state.value);
    locked(&state.digits);
    locked(&state.used);
    locked(&state.cursor);
    locked(&state.output);
    if let Some(output) = &state.output {
        locked(output.expose());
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
    if let Some(output) = &state.output {
        let bytes = output.expose();
        assert_ne!(bytes.len(), 0);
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

#[test]
fn protected_numbered_name_matches_existing_extension_and_full_u32_rules() {
    for (name, template) in [
        ("", " ($N)"),
        ("plain", "plain ($N)"),
        (".profile", ".profile ($N)"),
        ("a.", "a ($N)."),
        ("a.txt", "a ($N).txt"),
        ("a.tar.gz", "a.tar ($N).gz"),
        ("a.pdf.pqkf", "a ($N).pdf.pqkf"),
        ("a.pqkf", "a ($N).pqkf"),
        ("ä😀.txt.pqkf", "ä😀 ($N).txt.pqkf"),
    ] {
        for number in [0, 1, 2, 99, u32::MAX] {
            let actual = numbered(name, number).unwrap();
            assert_eq!(
                actual.expose().unwrap(),
                template.replace("$N", &number.to_string())
            );
            locked(actual.expose().unwrap().as_bytes());
            assert_eq!(format!("{actual:?}"), "[REDACTED]");
        }
    }
}

#[test]
fn numbered_name_unwind_restores_actual_kernel_lock_baseline() {
    isolated_test(
        "files::numbered_target_name::tests::cleanup_child",
        "PQKEEP_NUMBERED_NAME_CLEANUP",
    );
}

#[test]
#[ignore = "DE/EN: Eigenes begrenztes Kind / own bounded child"]
fn cleanup_child() {
    assert_eq!(std::env::var("PQKEEP_NUMBERED_NAME_CLEANUP").unwrap(), "1");
    drop(numbered("public.txt.pqkf", u32::MAX).unwrap());
    let before = crate::hardening::memlock::stats().locked_pages;
    assert!(
        std::panic::catch_unwind(|| {
            let name = numbered("public.txt.pqkf", u32::MAX).unwrap();
            locked(name.expose().unwrap().as_bytes());
            std::panic::resume_unwind(Box::new(()));
        })
        .is_err()
    );
    assert_eq!(crate::hardening::memlock::stats().locked_pages, before);
}
