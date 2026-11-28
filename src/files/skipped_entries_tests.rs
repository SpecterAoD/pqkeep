//! DE: Echte Skip-Records, Wachstum, Cursor und Speicherfehler prüfen.
//! EN: Verify actual skip records, growth, cursors and memory failures.
#![allow(clippy::unwrap_used)]
use super::*;

#[cfg(windows)]
fn physical<T: ?Sized>(value: &T) {
    let mut query =
        SecretState::new(pqkeep_platform::memory_fixture::MemoryLockQuery::empty()).unwrap();
    let start = std::ptr::from_ref(value).addr();
    assert!(query.get_mut().is_locked(start).unwrap());
    assert!(
        query
            .get_mut()
            .is_locked(start + size_of_val(value) - 1)
            .unwrap()
    );
}

fn owners(entries: &SkippedEntries) {
    let state = entries.0.as_ref().unwrap().get();
    crate::locked_owner_test_support::locked(state);
    crate::locked_owner_test_support::locked(state.records.expose());
    #[cfg(windows)]
    {
        physical(state);
        physical(state.records.expose());
    }
    for record in &state.records.expose()[..state.used] {
        crate::locked_owner_test_support::locked(record);
        record.path.as_ref().unwrap().assert_owner_locked();
    }
}

#[test]
fn growing_records_and_rewound_cursor_keep_paths_and_order() {
    let mut entries = SkippedEntries::default();
    for index in 0..65 {
        entries
            .push(
                ConfidentialText::from_text(&format!("skip-{index:03}")).unwrap(),
                SkipReason::InvalidName,
            )
            .unwrap();
        owners(&entries);
    }
    let mut cursor = entries.try_iter().unwrap();
    crate::locked_owner_test_support::locked(cursor.0.get());
    #[cfg(windows)]
    physical(cursor.0.get());
    for index in 0..65 {
        let record = cursor.next().unwrap().unwrap();
        let equal = record.path().unwrap() == format!("skip-{index:03}");
        assert!(equal);
        assert_eq!(record.reason().unwrap(), SkipReason::InvalidName);
    }
    assert!(cursor.next().is_none());
    cursor.rewind();
    let equal = cursor.next().unwrap().unwrap().path().unwrap() == "skip-000";
    assert!(equal);
    assert!(entries.get(65).is_err());
    assert!(!format!("{entries:?}").contains("skip-000"));
    assert!(!format!("{:?}", entries.get(0).unwrap()).contains("skip-000"));
}

#[test]
fn real_walker_retains_lossy_skip_names_in_locked_records() {
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let invalid_name = String::from("CON");
    #[cfg(windows)]
    let invalid_name = "ä".repeat(128);
    std::fs::write(root.path().join(&invalid_name), b"public fixture").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        std::fs::write(
            root.path().join(std::ffi::OsStr::from_bytes(b"bad\xff")),
            b"public fixture",
        )
        .unwrap();
    }
    let (_, entries) = super::super::walk::collect_dir(root.path()).unwrap();
    owners(&entries);
    let equal = entries.get(0).unwrap().path().unwrap() == invalid_name;
    assert!(equal);
    assert_eq!(
        entries.get(0).unwrap().reason().unwrap(),
        SkipReason::InvalidName
    );
    #[cfg(unix)]
    {
        let equal = entries.get(1).unwrap().path().unwrap() == "bad�";
        assert!(equal);
        assert_eq!(
            entries.get(1).unwrap().reason().unwrap(),
            SkipReason::NonUtf8Name
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn actual_skip_denial_and_unwind_run_in_own_child() {
    use rustix::process::{Resource, getrlimit};
    let before = getrlimit(Resource::Memlock);
    crate::locked_owner_test_support::isolated_test(
        "files::skipped_entries::tests::skip_denial_child",
        "PQKEEP_SKIP_CHILD",
    );
    assert_eq!(getrlimit(Resource::Memlock), before);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "DE/EN: Nur eigenes begrenztes Kind / bounded own child only"]
fn skip_denial_child() {
    use crate::hardening::memlock;
    use rustix::process::{Resource, getrlimit, setrlimit};
    let baseline = memlock::stats().locked_pages;
    let kernel_baseline = kernel_locked_bytes();
    let result = std::panic::catch_unwind(|| {
        let mut entries = SkippedEntries::default();
        for index in 0..32 {
            entries
                .push(
                    ConfidentialText::from_text(&format!("skip-{index:03}")).unwrap(),
                    SkipReason::InvalidName,
                )
                .unwrap();
        }
        owners(&entries);
        let live = memlock::stats().locked_pages;
        let kernel_live = kernel_locked_bytes();
        let path = ConfidentialText::from_text("new").unwrap();
        let mut limit = getrlimit(Resource::Memlock);
        limit.current = Some(0);
        setrlimit(Resource::Memlock, limit).unwrap();
        assert!(matches!(
            entries.push(path, SkipReason::Symlink),
            Err(Error::MemoryLock)
        ));
        assert_eq!(entries.len(), 32);
        assert_eq!(memlock::stats().locked_pages, live);
        assert_eq!(kernel_locked_bytes(), kernel_live);
        assert!(matches!(entries.try_iter(), Err(Error::MemoryLock)));
        let equal = entries.get(0).unwrap().path().unwrap() == "skip-000";
        assert!(equal);
        owners(&entries);
        std::panic::resume_unwind(Box::new(()));
    });
    assert!(result.is_err());
    assert_eq!(memlock::stats().locked_pages, baseline);
    assert_eq!(kernel_locked_bytes(), kernel_baseline);
}

#[cfg(target_os = "linux")]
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
        .checked_mul(1024)
        .unwrap()
}
