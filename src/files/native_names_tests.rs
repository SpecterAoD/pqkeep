//! DE: Native Sortierreihenfolge, geschützte Arenen und tatsächliche Wachstumsfehler.
//! EN: Native ordering, protected arenas and actual growth failures.
#![allow(clippy::unwrap_used)]
use super::*;
use crate::locked_owner_test_support::locked;

fn owners(names: &NativeNames) {
    let state = names.0.get();
    locked(state);
    state.records.assert_metadata_locked();
    state.order.assert_metadata_locked();
    locked(state.records.expose());
    locked(state.order.expose());
    for record in &state.records.expose()[..state.used] {
        record.path.as_ref().unwrap().assert_owner_locked();
    }
}

#[test]
fn native_byte_order_and_directory_flags_survive_growth_sort_and_rewind() {
    for length in [0, 1, 2, 3, 16, 17, 31, 32, 65] {
        let mut names = NativeNames::prepare().unwrap();
        let mut expected = Vec::new();
        for index in (0..length).rev() {
            let bytes = [format!("name-{}", index % 5).as_bytes(), &[255 - index]].concat();
            names.push(&bytes).unwrap();
            if index % 2 == 0 {
                names.set_directory().unwrap();
            }
            names.advance().unwrap();
            expected.push((bytes, index % 2 == 0));
        }
        names.rewind();
        names.sort().unwrap();
        owners(&names);
        expected.sort_by(|a, b| a.0.cmp(&b.0));
        for (bytes, directory) in expected {
            let name = names.current().unwrap().unwrap();
            let equal = name.c_str().unwrap().to_bytes() == bytes;
            assert!(equal);
            assert_eq!(names.directory().unwrap(), directory);
            names.advance().unwrap();
        }
        assert!(names.current().unwrap().is_none());
        assert!(names.advance().is_err());
        names.rewind();
        assert_eq!(names.current().unwrap().is_some(), length != 0);
    }
}

#[test]
fn equal_names_keep_original_stable_order_and_rejected_bytes_leave_old_slots_valid() {
    let mut names = NativeNames::prepare().unwrap();
    for directory in [true, false, true] {
        names.push(b"same").unwrap();
        if directory {
            names.set_directory().unwrap();
        }
        names.advance().unwrap();
    }
    for invalid in [&b""[..], &b"bad/name"[..], &b"bad\0name"[..]] {
        assert!(names.push(invalid).is_err());
    }
    assert_eq!(names.0.get().used, 3);
    names.rewind();
    names.sort().unwrap();
    for expected in [true, false, true] {
        assert_eq!(names.directory().unwrap(), expected);
        names.advance().unwrap();
    }
    owners(&names);
}

#[test]
fn actual_partial_name_growth_denial_runs_in_owned_child() {
    use rustix::process::{Resource, getrlimit};
    let before = getrlimit(Resource::Memlock);
    crate::locked_owner_test_support::isolated_test(
        "files::native_names::tests::partial_growth_child",
        "PQKEEP_NATIVE_NAMES_CHILD",
    );
    assert_eq!(getrlimit(Resource::Memlock), before);
}

fn kernel_locked_bytes() -> usize {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("VmLck:"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse::<usize>()
        .unwrap()
        * 1024
}

#[test]
#[ignore = "DE/EN: Nur eigenes begrenztes Kind / bounded own child only"]
fn partial_growth_child() {
    use crate::hardening::memlock;
    use rustix::process::{Resource, getrlimit, setrlimit};
    assert_eq!(std::env::var("PQKEEP_NATIVE_NAMES_CHILD").unwrap(), "1");
    let baseline = (memlock::stats().locked_pages, kernel_locked_bytes());
    let mut names = NativeNames::prepare().unwrap();
    let page = region::page::size();
    let bytes = vec![b'x'; 2 * page];
    for _ in 0..16 {
        names.push(&bytes).unwrap();
    }
    let live = (memlock::stats().locked_pages, kernel_locked_bytes());
    let budget = u64::try_from(kernel_locked_bytes().checked_add(12 * page).unwrap()).unwrap();
    let mut limit = getrlimit(Resource::Memlock);
    assert!(limit.current.is_none_or(|original| budget < original));
    limit.current = Some(budget);
    setrlimit(Resource::Memlock, limit).unwrap();
    assert!(matches!(names.push(&bytes), Err(Error::MemoryLock)));
    let state = names.0.get();
    assert_eq!(state.used, 16);
    assert!(state.scan > 0 && state.scan < state.used);
    owners(&names);
    assert_eq!((memlock::stats().locked_pages, kernel_locked_bytes()), live);
    drop(names);
    assert_eq!(
        (memlock::stats().locked_pages, kernel_locked_bytes()),
        baseline
    );
}
