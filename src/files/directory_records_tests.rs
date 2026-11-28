//! DE: Öffentliche NT-Layoutfixtures, Grenzen und überlappende/abgeschnittene Records.
//! EN: Public NT layout fixtures, bounds and overlapping/truncated records.
#![allow(clippy::unwrap_used)]
use super::*;
use crate::crypto::{secret_state::SecretState, secret_workspace::SecretWorkspace};

#[test]
fn actual_cursor_is_prelocked_and_two_records_end_exactly_at_reported_bytes() {
    let mut words = SecretWorkspace::<u32>::zeroed(8).unwrap();
    words
        .expose_mut()
        .copy_from_slice(&[16, 9, 2, 65, 0, 10, 4, 0xdc00_d800]);
    let mut cursor = SecretState::new(Records::default()).unwrap();
    crate::locked_owner_test_support::locked(cursor.get());
    cursor.get_mut().begin(32, words.expose()).unwrap();
    cursor.get_mut().header(words.expose()).unwrap();
    assert_eq!(
        (
            cursor.get().position,
            cursor.get().next,
            cursor.get().name_bytes
        ),
        (0, 16, 2)
    );
    cursor.get_mut().position = cursor.get().next;
    cursor.get_mut().header(words.expose()).unwrap();
    assert_eq!(
        (
            cursor.get().position,
            cursor.get().next,
            cursor.get().name_bytes
        ),
        (16, 32, 4)
    );
    cursor.get_mut().position = cursor.get().next;
    assert!(cursor.get_mut().header(words.expose()).is_err());
    crate::locked_owner_test_support::locked(cursor.get());
}

#[test]
fn malformed_lengths_offsets_and_unavailable_prefixes_are_errors() {
    for (next, bytes, count) in [
        (0, 0, 16),
        (0, 3, 16),
        (0, 6, 16),
        (0, u32::MAX, 16),
        (4, 2, 32),
        (12, 2, 32),
        (18, 2, 32),
        (28, 2, 32),
        (32, 2, 32),
        (u32::MAX, 2, 32),
    ] {
        let mut words = SecretWorkspace::<u32>::zeroed(8).unwrap();
        words.expose_mut()[0] = next;
        words.expose_mut()[2] = bytes;
        let mut cursor = SecretState::new(Records::default()).unwrap();
        cursor.get_mut().begin(count, words.expose()).unwrap();
        assert!(cursor.get_mut().header(words.expose()).is_err());
    }
    let words = SecretWorkspace::<u32>::zeroed(4).unwrap();
    for count in [0, 1, 11, 17, usize::MAX] {
        let mut cursor = SecretState::new(Records::default()).unwrap();
        assert!(cursor.get_mut().begin(count, words.expose()).is_err());
    }
}

#[test]
fn corrupt_later_record_and_maximum_cursor_never_become_success_or_panic() {
    let mut words = SecretWorkspace::<u32>::zeroed(8).unwrap();
    words
        .expose_mut()
        .copy_from_slice(&[16, 0, 2, 65, 0, 0, 6, 66]);
    let mut cursor = SecretState::new(Records::default()).unwrap();
    cursor.get_mut().begin(32, words.expose()).unwrap();
    cursor.get_mut().header(words.expose()).unwrap();
    cursor.get_mut().position = cursor.get().next;
    assert!(cursor.get_mut().header(words.expose()).is_err());
    cursor.get_mut().position = usize::MAX;
    assert!(cursor.get_mut().header(words.expose()).is_err());
    cursor.get_mut().position = 1;
    assert!(cursor.get_mut().header(words.expose()).is_err());
    cursor.get_mut().zeroize();
    assert_eq!(
        (
            cursor.get().used,
            cursor.get().position,
            cursor.get().next,
            cursor.get().name_bytes
        ),
        (0, 0, 0, 0)
    );
}
