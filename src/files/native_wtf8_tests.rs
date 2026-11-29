//! DE: Öffentliche std-WTF8-Referenz einschließlich aller einzelnen UTF16-Einheiten.
//! EN: Public std WTF8 oracle, including every individual UTF16 unit.
#![allow(clippy::unwrap_used)]
use super::*;
use std::{ffi::OsString, os::windows::ffi::OsStringExt};

fn reference(units: &[u16]) {
    let expected = OsString::from_wide(units);
    let key = Key::from_units(units).unwrap();
    let equal = key.bytes() == expected.as_encoded_bytes();
    assert!(equal);
    let equal = key.text().unwrap() == expected.to_str();
    assert!(equal);
}

#[test]
fn every_utf16_unit_and_paired_mixed_boundaries_match_std_encoded_bytes() {
    reference(&[]);
    for unit in 0..=u16::MAX {
        reference(&[unit]);
    }
    for units in [
        &[0xd800, 0xdc00][..],
        &[0xdbff, 0xdfff][..],
        &[0xd800, 65, 0xdbff, 0xdfff, 0xdc00][..],
        &[0xd800, 0xd800, 0xdc00, 0xdc00][..],
        &[0xe000, 0xd800, 0xdc00][..],
    ] {
        reference(units);
    }
    let mut seed = 7_u32;
    for length in 0..128 {
        let units: Vec<_> = (0..length)
            .map(|_| {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                u16::try_from(seed & 0xffff).unwrap()
            })
            .collect();
        reference(&units);
    }
}

fn locked(key: &Key) {
    crate::locked_owner_test_support::locked(key.0.get());
    crate::locked_owner_test_support::locked(key.bytes());
    key.0.get().bytes.assert_metadata_locked();
    let mut query =
        SecretState::new(pqkeep_platform::memory_fixture::MemoryLockQuery::empty()).unwrap();
    for (start, len) in [
        (
            std::ptr::from_ref(key.0.get()).addr(),
            size_of_val(key.0.get()),
        ),
        (key.bytes().as_ptr().addr(), key.bytes().len()),
    ] {
        assert!(query.get_mut().is_locked(start).unwrap());
        assert!(query.get_mut().is_locked(start + len - 1).unwrap());
    }
}

#[test]
fn actual_key_bytes_and_retained_encoder_state_stay_locked_through_move_and_copy() {
    let key = Key::from_units(&[65, 0xd800, 0xdc00, 0xdfff]).unwrap();
    locked(&key);
    let moved = Box::new(key);
    locked(&moved);
    let copy = moved.try_duplicate().unwrap();
    locked(&copy);
    let equal = moved.bytes() == copy.bytes();
    assert!(equal);
    assert!(!std::ptr::eq(moved.bytes().as_ptr(), copy.bytes().as_ptr()));
    assert!(copy.text().unwrap().is_none());
}
