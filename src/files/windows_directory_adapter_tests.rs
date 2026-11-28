//! DE: Echter synchroner NT-Caller mit gesperrten SDK-/Ausgaberecords, nur öffentliche Fixtures.
//! EN: Actual synchronous NT caller with locked SDK/output records; public fixtures only.
#![allow(clippy::unwrap_used)]
use crate::crypto::{secret_state::SecretState, secret_workspace::SecretWorkspace};
use pqkeep_platform::{DirectoryRead, memory_fixture::MemoryLockQuery};
use std::{
    ffi::OsString,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::Path,
};

fn reader(path: &Path) -> SecretState<DirectoryRead> {
    let encoded = super::native_path::NativePath::from_path(path).unwrap();
    let mut reader = SecretState::new(DirectoryRead::empty()).unwrap();
    reader
        .get_mut()
        .open_into(encoded.encoded().unwrap())
        .unwrap();
    reader
}

fn locked<T: ?Sized>(value: &T) {
    crate::locked_owner_test_support::locked(value);
    let mut query = SecretState::new(MemoryLockQuery::empty()).unwrap();
    let start = std::ptr::from_ref(value).addr();
    assert!(query.get_mut().is_locked(start).unwrap());
    assert!(
        query
            .get_mut()
            .is_locked(start + size_of_val(value) - 1)
            .unwrap()
    );
}

fn public_names(words: &[u32], count: usize) -> Vec<Vec<u16>> {
    let mut cursor = 0;
    let mut names = Vec::new();
    loop {
        assert!(cursor % 4 == 0 && cursor + 12 <= count);
        let header = &words[cursor / 4..];
        let next = usize::try_from(header[0]).unwrap();
        let bytes = usize::try_from(header[2]).unwrap();
        assert!(bytes % 2 == 0 && cursor + 12 + bytes <= count);
        let units: Vec<_> = (0..bytes / 2)
            .map(|index| {
                let word = header[3 + index / 2];
                u16::try_from((word >> (16 * (index % 2))) & 0xffff).unwrap()
            })
            .collect();
        if units != [46] && units != [46, 46] {
            names.push(units);
        }
        if next == 0 {
            return names;
        }
        assert!(next % 4 == 0 && next >= 12 + bytes);
        cursor = cursor.checked_add(next).unwrap();
        assert!(cursor < count);
    }
}

#[test]
fn actual_nt_directory_output_and_status_are_prelocked_and_preserve_raw_utf16_names() {
    let root = tempfile::tempdir().unwrap();
    for name in [
        OsString::from("a"),
        OsString::from("ä😀"),
        OsString::from_wide(&[0xd800]),
    ] {
        std::fs::write(root.path().join(name), b"public NT fixture").unwrap();
    }
    let mut expected: Vec<_> = std::fs::read_dir(root.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().encode_wide().collect::<Vec<_>>())
        .collect();
    let mut reader = reader(root.path());
    let mut output = SecretWorkspace::<u32>::zeroed(16_388).unwrap();
    let mut names = Vec::new();
    let mut ended = false;
    for _ in 0..100 {
        locked(reader.get());
        output.assert_metadata_locked();
        locked(output.expose());
        let Some(count) = reader.get_mut().capture(output.expose_mut()).unwrap() else {
            ended = true;
            break;
        };
        locked(reader.get());
        locked(output.expose());
        names.extend(public_names(output.expose(), count));
    }
    assert!(ended);
    assert!(
        reader
            .get_mut()
            .capture(output.expose_mut())
            .unwrap()
            .is_none()
    );
    expected.sort();
    names.sort();
    let equal = names == expected;
    assert!(equal);
}

#[test]
fn empty_directory_finishes_and_missing_nul_and_regular_file_are_not_empty_success() {
    let root = tempfile::tempdir().unwrap();
    let mut output = SecretWorkspace::<u32>::zeroed(16_388).unwrap();
    let mut empty = reader(root.path());
    let mut ended = false;
    for _ in 0..8 {
        let Some(count) = empty.get_mut().capture(output.expose_mut()).unwrap() else {
            ended = true;
            break;
        };
        let empty_names = public_names(output.expose(), count).is_empty();
        assert!(empty_names);
    }
    assert!(ended);
    let missing = super::native_path::NativePath::from_path(&root.path().join("missing")).unwrap();
    let mut failed = SecretState::new(DirectoryRead::empty()).unwrap();
    assert!(
        failed
            .get_mut()
            .open_into(missing.encoded().unwrap())
            .is_err()
    );
    assert!(failed.get_mut().capture(output.expose_mut()).is_err());
    let mut failed = SecretState::new(DirectoryRead::empty()).unwrap();
    assert!(failed.get_mut().open_into(&[65, 0, 66, 0]).is_err());
    let file = root.path().join("file");
    std::fs::write(&file, b"public fixture").unwrap();
    let encoded = super::native_path::NativePath::from_path(&file).unwrap();
    let mut regular = SecretState::new(DirectoryRead::empty()).unwrap();
    assert!(
        regular
            .get_mut()
            .open_into(encoded.encoded().unwrap())
            .is_err()
    );
    assert!(regular.get_mut().capture(output.expose_mut()).is_err());
}

#[test]
fn actual_small_kernel_buffer_failure_never_becomes_truncation_or_resumable_success() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("a".repeat(128)), b"public fixture").unwrap();
    let mut reader = reader(root.path());
    let mut output = SecretWorkspace::<u32>::zeroed(8).unwrap();
    let mut failed = false;
    for _ in 0..8 {
        match reader.get_mut().capture(output.expose_mut()) {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    assert!(failed);
    locked(reader.get());
    locked(output.expose());
    assert!(reader.get_mut().capture(output.expose_mut()).is_err());
}

#[test]
fn actual_own_handle_and_lock_cleanup_run_in_a_bounded_windows_child() {
    crate::locked_owner_test_support::isolated_test(
        "files::windows_directory_adapter_tests::handle_cleanup_child",
        "PQKEEP_WINDOWS_DIRECTORY_CHILD",
    );
}

#[test]
#[ignore = "DE/EN: Nur eigenes begrenztes Kind / bounded own child only"]
fn handle_cleanup_child() {
    assert_eq!(
        std::env::var("PQKEEP_WINDOWS_DIRECTORY_CHILD").unwrap(),
        "1"
    );
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("public");
    std::fs::write(&file, b"public fixture").unwrap();
    active_reader(root.path(), false);
    let baseline = own_resources();
    active_reader(root.path(), false);
    assert_eq!(own_resources(), baseline);
    let result = std::panic::catch_unwind(|| active_reader(root.path(), true));
    assert!(result.is_err());
    assert_eq!(own_resources(), baseline);
    {
        let encoded = super::native_path::NativePath::from_path(&file).unwrap();
        let mut reader = SecretState::new(DirectoryRead::empty()).unwrap();
        assert!(
            reader
                .get_mut()
                .open_into(encoded.encoded().unwrap())
                .is_err()
        );
    }
    assert_eq!(own_resources(), baseline);
}

fn active_reader(path: &Path, unwind: bool) {
    let mut reader = reader(path);
    let mut output = SecretWorkspace::<u32>::zeroed(16_388).unwrap();
    assert!(
        reader
            .get_mut()
            .capture(output.expose_mut())
            .unwrap()
            .is_some()
    );
    locked(reader.get());
    locked(output.expose());
    if unwind {
        std::panic::resume_unwind(Box::new(()));
    }
}

fn own_resources() -> (u32, usize) {
    (
        pqkeep_platform::memory_fixture::own_handle_count().unwrap(),
        crate::hardening::memlock::stats().locked_pages,
    )
}

#[test]
fn state_errors_poison_before_open_after_reopen_and_after_invalid_buffer() {
    let root = tempfile::tempdir().unwrap();
    let encoded = super::native_path::NativePath::from_path(root.path()).unwrap();
    let path = encoded.encoded().unwrap();
    let mut output = SecretWorkspace::<u32>::zeroed(16_388).unwrap();
    let mut early = SecretState::new(DirectoryRead::empty()).unwrap();
    assert!(early.get_mut().capture(output.expose_mut()).is_err());
    assert!(early.get_mut().open_into(path).is_err());
    let mut reopened = reader(root.path());
    assert!(reopened.get_mut().open_into(path).is_err());
    assert!(reopened.get_mut().capture(output.expose_mut()).is_err());
    let mut short = reader(root.path());
    assert!(short.get_mut().capture(&mut []).is_err());
    assert!(short.get_mut().capture(output.expose_mut()).is_err());
}

#[test]
fn opened_directory_symlink_leaf_is_rejected_before_any_directory_query() {
    let root = tempfile::tempdir().unwrap();
    let link = root.path().join("link");
    std::os::windows::fs::symlink_dir(root.path(), &link).unwrap();
    let encoded = super::native_path::NativePath::from_path(&link).unwrap();
    let mut reader = SecretState::new(DirectoryRead::empty()).unwrap();
    assert!(
        reader
            .get_mut()
            .open_into(encoded.encoded().unwrap())
            .is_err()
    );
    let mut output = SecretWorkspace::<u32>::zeroed(16_388).unwrap();
    assert!(reader.get_mut().capture(output.expose_mut()).is_err());
}
