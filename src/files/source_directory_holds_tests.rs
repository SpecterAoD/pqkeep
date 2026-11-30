//! DE: Windows-Duplikate bleiben bis Walk-Ende in gesperrten echten Slots.
//! EN: Windows duplicates stay in locked actual slots until walk completion.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::locked_owner_test_support::{isolated_test, locked};
use crate::{
    files::{native_path::NativePath, source_directory::Directory},
    fs_identity::Identity,
};

fn physical(holds: &Holds, expected: &Identity) {
    let state = holds.0.get();
    locked(state);
    let slots = state.records.as_ref().unwrap().expose();
    locked(slots);
    for slot in &slots[..state.used] {
        locked(slot);
        assert!(
            Identity::of(slot.0.as_ref().unwrap())
                .unwrap()
                .matches(expected)
        );
    }
    let mut query =
        SecretState::new(pqkeep_platform::memory_fixture::MemoryLockQuery::empty()).unwrap();
    for (address, len) in [
        (std::ptr::from_ref(state).addr(), size_of_val(state)),
        (slots.as_ptr().addr(), size_of_val(slots)),
    ] {
        assert!(query.get_mut().is_locked(address).unwrap());
        assert!(query.get_mut().is_locked(address + len - 1).unwrap());
    }
}

#[test]
fn actual_retained_handles_survive_slot_growth_and_prevent_directory_replacement() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("public source");
    let moved = root.path().join("public moved");
    std::fs::create_dir(&source).unwrap();
    let expected = Identity::at(&source).unwrap();
    let path = NativePath::from_io_path(&source).unwrap();
    let directory = Directory::open(&path, &expected).unwrap();
    let mut holds = Holds::new().unwrap();
    for _ in 0..40 {
        holds.retain(directory.file().unwrap()).unwrap();
        physical(&holds, &expected);
    }
    assert_eq!(holds.0.get().used, 40);
    let address = std::ptr::from_ref(holds.0.get());
    let moved_holds = Box::new(holds);
    assert!(std::ptr::eq(
        address,
        std::ptr::from_ref(moved_holds.0.get())
    ));
    drop(directory);
    assert!(std::fs::rename(&source, &moved).is_err());
    physical(&moved_holds, &expected);
    drop(moved_holds);
    std::fs::rename(&source, &moved).unwrap();
    assert!(Identity::at(&moved).unwrap().matches(&expected));
}

#[test]
fn retained_directory_unwind_releases_own_handles_and_locked_slots() {
    isolated_test(
        "files::source_directory_holds::tests::cleanup_child",
        "PQKEEP_SOURCE_HOLDS_CLEANUP",
    );
}

#[test]
#[ignore = "DE/EN: Eigenes begrenztes Kind / own bounded child"]
fn cleanup_child() {
    assert_eq!(std::env::var("PQKEEP_SOURCE_HOLDS_CLEANUP").unwrap(), "1");
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("public source");
    let moved = root.path().join("public moved");
    std::fs::create_dir(&source).unwrap();
    let expected = Identity::at(&source).unwrap();
    let path = NativePath::from_io_path(&source).unwrap();
    drop(Directory::open(&path, &expected).unwrap());
    let baseline = crate::hardening::memlock::stats().locked_pages;
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let directory = Directory::open(&path, &expected).unwrap();
            let mut holds = Holds::new().unwrap();
            for _ in 0..40 {
                holds.retain(directory.file().unwrap()).unwrap();
            }
            physical(&holds, &expected);
            std::panic::resume_unwind(Box::new(()));
        }))
        .is_err()
    );
    assert_eq!(crate::hardening::memlock::stats().locked_pages, baseline);
    std::fs::rename(&source, &moved).unwrap();
}
