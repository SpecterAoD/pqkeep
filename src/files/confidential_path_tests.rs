#![allow(clippy::unwrap_used)]
use super::*;
use crate::locked_owner_test_support::{isolated_test, locked};

fn physical(path: &ConfidentialPath) {
    let state = path.0.get();
    locked(state);
    locked(&state.path);
    locked(&state.lock);
    locked(path.expose().as_os_str().as_encoded_bytes());
    let (start, bytes) = state.path.allocation_range();
    assert!(state.lock.complete(start, bytes));
    // DE/EN: Jede Seite der vollen Kapazitaet / every page of the full capacity.
    if bytes != 0 {
        for offset in (0..bytes).step_by(region::page::size()) {
            assert!(crate::hardening::memlock::is_locked(start + offset));
        }
        assert!(crate::hardening::memlock::is_locked(start + bytes - 1));
    }
}

#[test]
fn owner_and_full_allocation_are_locked_before_native_fill() {
    let mut path = ConfidentialPath::empty().unwrap();
    locked(path.0.get());
    path.0.get_mut().prepare(8192).unwrap();
    physical(&path);
    let allocation = path.0.get().path.allocation_range();
    path.0
        .get_mut()
        .path
        .append_os(Path::new("public root/ä.txt").as_os_str())
        .unwrap();
    physical(&path);
    let stable = allocation == path.0.get().path.allocation_range();
    assert!(stable);
    assert_eq!(path.expose(), Path::new("public root/ä.txt"));
}

#[test]
fn record_and_payload_stay_locked_across_moves_and_fallible_duplicates() {
    let source = Path::new("public root/ä.txt");
    let path = ConfidentialPath::from_path(source).unwrap();
    let address = std::ptr::from_ref(path.0.get());
    let moved = Box::new(path);
    assert!(std::ptr::eq(address, std::ptr::from_ref(moved.0.get())));
    physical(&moved);
    assert_eq!(moved.expose(), source);
    let duplicate = moved.try_duplicate().unwrap();
    physical(&duplicate);
    assert_eq!(duplicate.expose(), source);
    let distinct =
        moved.0.get().path.allocation_range().0 != duplicate.0.get().path.allocation_range().0;
    assert!(distinct);
    assert_eq!(format!("{duplicate:?}"), "ConfidentialPath([REDACTED])");
}

#[test]
fn empty_and_zeroized_paths_remain_valid_and_idempotent() {
    let mut path = ConfidentialPath::from_path(Path::new("public fixture")).unwrap();
    let address = std::ptr::from_ref(path.0.get());
    path.zeroize();
    assert!(path.expose().as_os_str().is_empty());
    locked(path.0.get());
    assert!(std::ptr::eq(address, std::ptr::from_ref(path.0.get())));
    path.zeroize();
    let duplicate = path.try_duplicate().unwrap();
    physical(&duplicate);
    assert_eq!(duplicate.expose(), Path::new(""));
}

#[test]
fn oversized_input_is_rejected_without_changing_the_source() {
    let source = "x".repeat(MAX_ENCODED + 1);
    assert!(matches!(
        ConfidentialPath::from_path(Path::new(&source)),
        Err(Error::InvalidInput { field: "path" })
    ));
    assert_eq!(source.len(), MAX_ENCODED + 1);
    assert!(source.bytes().all(|byte| byte == b'x'));
}

#[cfg(unix)]
#[test]
fn non_unicode_unix_path_roundtrips_without_loss() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    let source = Path::new(OsStr::from_bytes(b"public/\xff\x80"));
    let path = ConfidentialPath::from_path(source).unwrap();
    physical(&path);
    assert_eq!(
        path.expose().as_os_str().as_bytes(),
        source.as_os_str().as_bytes()
    );
}

#[cfg(windows)]
#[test]
fn non_unicode_windows_path_roundtrips_without_loss() {
    use std::{
        ffi::OsString,
        os::windows::ffi::{OsStrExt, OsStringExt},
    };
    let source = OsString::from_wide(&[0x43, 0x3a, 0x5c, 0xd800, 0x5c, 0xdc00]);
    let path = ConfidentialPath::from_path(Path::new(&source)).unwrap();
    physical(&path);
    assert!(
        path.expose()
            .as_os_str()
            .encode_wide()
            .eq(source.encode_wide())
    );
}

#[test]
fn native_path_unwind_cleanup_is_bounded() {
    isolated_test(
        "files::confidential_path::tests::cleanup_child",
        "PQKEEP_NATIVE_PATH_CLEANUP",
    );
}

#[test]
#[ignore = "DE/EN: Eigenes begrenztes Kind / own bounded child"]
fn cleanup_child() {
    assert_eq!(std::env::var("PQKEEP_NATIVE_PATH_CLEANUP").unwrap(), "1");
    drop(ConfidentialPath::from_path(Path::new("warmup")).unwrap());
    let before = crate::hardening::memlock::stats().locked_pages;
    assert!(
        std::panic::catch_unwind(|| {
            let path = ConfidentialPath::from_path(Path::new("public unwind fixture")).unwrap();
            physical(&path);
            let duplicate = path.try_duplicate().unwrap();
            physical(&duplicate);
            std::panic::resume_unwind(Box::new(()));
        })
        .is_err()
    );
    assert_eq!(crate::hardening::memlock::stats().locked_pages, before);
}
