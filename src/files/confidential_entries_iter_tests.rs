//! DE: Tatsächlichen Listen-Cursor, Move, Verweigerung und Cleanup prüfen.
//! EN: Check actual listing cursor, moves, refusal and cleanup.
#![allow(clippy::unwrap_used)]
use super::*;
use crate::{
    files::{ConfidentialText, EntryKind},
    locked_owner_test_support::{isolated_test, locked},
};

fn fixture() -> ConfidentialEntries {
    vec![ListEntry {
        path: ConfidentialText::from_text("public fixture").unwrap(),
        kind: EntryKind::File,
        bytes: Some(u64::MAX),
    }]
    .try_into()
    .unwrap()
}

fn physical(iter: &ConfidentialIter<'_>) {
    let state = iter.0.get();
    locked(state);
    locked(&state.source);
    locked(&state.position);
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
fn actual_cursor_source_position_and_borrowed_records_stay_locked_through_move_and_rewind() {
    let source = fixture();
    let mut iter = source.try_iter().unwrap();
    physical(&iter);
    let first = iter.next().unwrap();
    locked(first);
    first.path.assert_owner_locked();
    assert_eq!(first.bytes, Some(u64::MAX));
    assert!(iter.next().is_none());
    let mut moved = Box::new(iter);
    physical(&moved);
    moved.rewind();
    assert!(std::ptr::eq(moved.next().unwrap(), first));
    let empty = ConfidentialEntries::default();
    let mut empty = empty.try_iter().unwrap();
    physical(&empty);
    assert!(empty.next().is_none());
    empty.rewind();
    assert!(empty.next().is_none());
}

#[test]
fn actual_cursor_unwind_and_cleanup_execute_in_bounded_own_child() {
    isolated_test(
        "files::confidential_entries::iterator::tests::cleanup_child",
        "PQKEEP_LIST_CURSOR_CLEANUP_CHILD",
    );
}

#[test]
#[ignore = "DE/EN: Nur begrenztes eigenes Kind / bounded own child only"]
fn cleanup_child() {
    assert_eq!(
        std::env::var("PQKEEP_LIST_CURSOR_CLEANUP_CHILD").unwrap(),
        "1"
    );
    let source = fixture();
    drop(source.try_iter().unwrap());
    let baseline = snapshot();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut iter = source.try_iter().unwrap();
        assert!(iter.next().is_some());
        physical(&iter);
        std::panic::resume_unwind(Box::new(()));
    }));
    assert!(result.is_err());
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
fn real_cursor_denial_preserves_existing_source_and_parent_limits() {
    use rustix::process::{Resource, getrlimit};
    let before = getrlimit(Resource::Memlock);
    isolated_test(
        "files::confidential_entries::iterator::tests::denial_child",
        "PQKEEP_LIST_CURSOR_DENIAL_CHILD",
    );
    assert_eq!(getrlimit(Resource::Memlock), before);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "DE/EN: Nur begrenztes eigenes Kind / bounded own child only"]
fn denial_child() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    assert_eq!(
        std::env::var("PQKEEP_LIST_CURSOR_DENIAL_CHILD").unwrap(),
        "1"
    );
    let source = fixture();
    let mut original = source.try_iter().unwrap();
    let mut retained = Vec::with_capacity(2048);
    let baseline = snapshot();
    let mut limit = getrlimit(Resource::Memlock);
    limit.current = Some(0);
    setrlimit(Resource::Memlock, limit).unwrap();
    let mut denied = false;
    for _ in 0..2048 {
        match source.try_iter() {
            Ok(iter) => retained.push(iter),
            Err(error) => {
                assert_eq!(error, crate::Error::MemoryLock);
                denied = true;
                break;
            }
        }
    }
    assert!(denied);
    physical(&original);
    assert_eq!(original.next().unwrap().bytes, Some(u64::MAX));
    assert!(original.next().is_none());
    source[0].path.assert_owner_locked();
    drop(retained);
    assert_eq!(snapshot(), baseline);
}
