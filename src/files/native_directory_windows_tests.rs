//! DE: Tatsächliche NT-Traversierungsowner und rohe native Namensbytes beobachten.
//! EN: Observe actual NT traversal owners and raw native name units.
#![allow(clippy::unwrap_used)]
use super::*;
use std::{
    ffi::OsString,
    os::windows::ffi::{OsStrExt, OsStringExt},
};

fn physical<T: ?Sized>(value: &T) {
    crate::locked_owner_test_support::locked(value);
    let mut query =
        SecretState::new(pqkeep_platform::memory_fixture::MemoryLockQuery::empty()).unwrap();
    let start = std::ptr::from_ref(value).addr();
    for offset in (0..size_of_val(value)).step_by(region::page::size()) {
        assert!(query.get_mut().is_locked(start + offset).unwrap());
    }
    assert!(
        query
            .get_mut()
            .is_locked(start + size_of_val(value) - 1)
            .unwrap()
    );
}

pub(super) fn observe(state: &State) {
    physical(state);
    state.words.assert_metadata_locked();
    physical(state.words.expose());
    physical(state.name.encoded().unwrap());
}

#[test]
fn actual_native_directory_visit_preserves_all_non_dot_utf16_names() {
    let root = tempfile::tempdir().unwrap();
    for name in [
        OsString::from("a"),
        OsString::from("😀ä"),
        OsString::from_wide(&[0xd800]),
    ] {
        std::fs::write(root.path().join(name), b"public fixture").unwrap();
    }
    let mut expected: Vec<_> = std::fs::read_dir(root.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().encode_wide().collect::<Vec<_>>())
        .collect();
    let native = NativePath::from_path(root.path()).unwrap();
    let mut observed = Vec::new();
    visit(&native, |units| {
        physical(units);
        observed.push(units.to_vec());
        Ok(())
    })
    .unwrap();
    expected.sort();
    observed.sort();
    let equal = expected == observed;
    assert!(equal);
}

fn own_resources() -> (u32, usize) {
    (
        pqkeep_platform::memory_fixture::own_handle_count().unwrap(),
        crate::hardening::memlock::stats().locked_pages,
    )
}

#[test]
fn actual_native_traversal_cleanup_after_success_callback_error_and_unwind_is_bounded() {
    crate::locked_owner_test_support::isolated_test(
        "files::native_directory_windows::tests::traversal_cleanup_child",
        "PQKEEP_WINDOWS_NATIVE_TRAVERSAL_CHILD",
    );
}

#[test]
#[ignore = "DE/EN: Nur eigenes begrenztes Kind / bounded own child only"]
fn traversal_cleanup_child() {
    assert_eq!(
        std::env::var("PQKEEP_WINDOWS_NATIVE_TRAVERSAL_CHILD").unwrap(),
        "1"
    );
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("public"), b"public fixture").unwrap();
    let native = NativePath::from_path(root.path()).unwrap();
    visit(&native, |_| Ok(())).unwrap();
    let baseline = own_resources();
    visit(&native, |_| Ok(())).unwrap();
    assert_eq!(own_resources(), baseline);
    assert!(matches!(
        visit(&native, |_| Err(crate::Error::Crypto)),
        Err(crate::Error::Crypto)
    ));
    assert_eq!(own_resources(), baseline);
    let result = std::panic::catch_unwind(|| {
        let _ = visit(&native, |_| std::panic::resume_unwind(Box::new(())));
    });
    assert!(result.is_err());
    assert_eq!(own_resources(), baseline);
    for path in [root.path().join("public"), root.path().join("missing")] {
        {
            let native = NativePath::from_path(&path).unwrap();
            let mut called = false;
            assert!(
                visit(&native, |_| {
                    called = true;
                    Ok(())
                })
                .is_err()
            );
            assert!(!called);
        }
        assert_eq!(own_resources(), baseline);
    }
}
