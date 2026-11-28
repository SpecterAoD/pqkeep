//! DE: Tatsächliche Windows-Namensarenen, Wachstum und stabile WTF8-Reihenfolge.
//! EN: Actual Windows name arenas, growth and stable WTF8 ordering.
#![allow(clippy::unwrap_used)]
use super::*;
use std::{ffi::OsString, os::windows::ffi::OsStringExt};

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

fn owners(names: &NativeNames) {
    let state = names.0.get();
    physical(state);
    state.records.assert_metadata_locked();
    state.order.assert_metadata_locked();
    physical(state.records.expose());
    physical(state.order.expose());
    for record in &state.records.expose()[..state.used] {
        physical(record.path.as_ref().unwrap().encoded().unwrap());
        physical(record.key.as_ref().unwrap().bytes());
    }
}

#[test]
fn native_windows_arena_preserves_stable_std_order_flags_and_owners_through_growth() {
    let mut names = NativeNames::prepare().unwrap();
    let mut expected = Vec::new();
    for index in (0..65).rev() {
        let units = [65, 0xd800 + index % 9, 0xe000, 0xd800, 0xdc00];
        names.push(&units).unwrap();
        if index % 2 == 0 {
            names.set_directory().unwrap();
        }
        names.advance().unwrap();
        expected.push((OsString::from_wide(&units), index % 2 == 0));
    }
    owners(&names);
    for invalid in [&[][..], &[65, 0, 66][..], &[65, 47, 66][..]] {
        assert!(names.push(invalid).is_err());
    }
    names.rewind();
    names.sort().unwrap();
    expected.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, directory) in expected {
        let equal = names
            .0
            .get()
            .record(names.0.get().position)
            .unwrap()
            .key()
            .unwrap()
            == name.as_encoded_bytes();
        assert!(equal);
        assert_eq!(names.directory().unwrap(), directory);
        names.advance().unwrap();
    }
    assert!(names.current().unwrap().is_none());
    assert!(names.advance().is_err());
    names.rewind();
    assert!(names.current().unwrap().is_some());
    owners(&names);
}
