//! DE: Vollständige Listing-Owner vor Befüllung sperren und echte Verweigerung prüfen.
//! EN: Prelock complete listing owners and verify actual refusal before ingress.
#![allow(clippy::unwrap_used)]
use super::*;
use crate::locked_owner_test_support::{isolated_test, locked};

fn populated() -> Listing {
    let mut listing = Listing::empty().unwrap();
    listing
        .0
        .get_mut()
        .push(
            &Entry::fixture(
                ConfidentialText::from_text("public fixture").unwrap(),
                Some(17),
            )
            .unwrap(),
        )
        .unwrap();
    listing.0.get_mut().report = Report::with_counts(1, 0, 17).unwrap();
    listing
}

fn physical(listing: &Listing) {
    let state = listing.0.get();
    locked(state);
    locked(&state.entries);
    locked(&state.report);
    locked(&state.path_bytes);
    locked(&state.next_path_bytes);
    #[cfg(windows)]
    {
        let mut query =
            SecretState::new(pqkeep_platform::memory_fixture::MemoryLockQuery::empty()).unwrap();
        let start = std::ptr::from_ref(state).addr();
        for offset in (0..size_of_val(state)).step_by(region::page::size()) {
            assert!(query.get_mut().is_locked(start + offset).unwrap());
        }
        assert!(
            query
                .get_mut()
                .is_locked(start + size_of_val(state) - 1)
                .unwrap()
        );
    }
}

#[test]
fn actual_complete_listing_record_is_locked_before_population_and_stable_after_move() {
    let empty = Listing::empty().unwrap();
    physical(&empty);
    assert!(empty.entries().is_empty());
    let listing = populated();
    let address = std::ptr::from_ref(listing.0.get());
    physical(&listing);
    let moved = Box::new(listing);
    physical(&moved);
    assert!(std::ptr::eq(address, std::ptr::from_ref(moved.0.get())));
    assert_eq!(moved.entries()[0].path.expose().unwrap(), "public fixture");
    assert_eq!(moved.report().bytes(), 17);
    assert_eq!(format!("{moved:?}"), "Listing([REDACTED])");
    assert_eq!(*moved, populated());
}

#[test]
fn actual_listing_zeroization_clears_nested_presence_counts_and_budget_while_locked() {
    let mut listing = populated();
    listing.0.get_mut().next_path_bytes = usize::MAX;
    listing.0.get_mut().zeroize();
    physical(&listing);
    assert!(listing.entries().is_empty());
    assert_eq!(listing.report().files(), 0);
    assert_eq!(listing.report().bytes(), 0);
    assert_eq!(listing.0.get().path_bytes, 0);
    assert_eq!(listing.0.get().next_path_bytes, 0);
}

#[test]
fn actual_listing_unwind_and_cleanup_run_in_a_bounded_own_child() {
    isolated_test(
        "files::list::owner_tests::listing_cleanup_child",
        "PQKEEP_LISTING_CLEANUP_CHILD",
    );
}

#[test]
#[ignore = "DE/EN: Nur eigenes begrenztes Kind / bounded own child only"]
fn listing_cleanup_child() {
    assert_eq!(std::env::var("PQKEEP_LISTING_CLEANUP_CHILD").unwrap(), "1");
    drop(populated());
    let baseline = snapshot();
    assert!(
        std::panic::catch_unwind(|| {
            let listing = populated();
            physical(&listing);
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
fn actual_listing_factory_denial_preserves_existing_owner_and_parent_limit() {
    use rustix::process::{Resource, getrlimit};
    let before = getrlimit(Resource::Memlock);
    isolated_test(
        "files::list::owner_tests::listing_denial_child",
        "PQKEEP_LISTING_DENIAL_CHILD",
    );
    assert_eq!(getrlimit(Resource::Memlock), before);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "DE/EN: Nur eigenes begrenztes Kind / bounded own child only"]
fn listing_denial_child() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    assert_eq!(std::env::var("PQKEEP_LISTING_DENIAL_CHILD").unwrap(), "1");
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
        match Listing::empty() {
            Ok(listing) => retained.push(listing),
            Err(error) => {
                assert_eq!(error, Error::MemoryLock);
                denied = true;
                break;
            }
        }
    }
    assert!(denied);
    // DE: Selbst eine nicht vorhandene Quelle darf vor der Sperre nicht geöffnet werden.
    // EN: Even an absent source must not be opened before the lock is established.
    assert_eq!(
        list(Path::new(""), &Unlock::Passphrase(passphrase.as_ref())),
        Err(Error::MemoryLock)
    );
    assert_eq!(
        original.entries()[0].path.expose().unwrap(),
        "public fixture"
    );
    assert_eq!(original.report().bytes(), 17);
    drop(retained);
    assert_eq!(snapshot(), baseline);
}
