//! DE: Konkretes pending-surrogate und Iteratorgeometrie bleiben gesperrt.
//! EN: Concrete pending surrogate and iterator geometry remain locked.
#![allow(clippy::unwrap_used)]
use super::*;

fn locked(value: &LockedWide<'_>) {
    let state = value.0.get();
    crate::locked_owner_test_support::locked(state);
    let mut query =
        SecretState::new(pqkeep_platform::memory_fixture::MemoryLockQuery::empty()).unwrap();
    let start = std::ptr::from_ref(state).addr();
    assert!(query.get_mut().is_locked(start).unwrap());
    assert!(
        query
            .get_mut()
            .is_locked(start + size_of_val(state) - 1)
            .unwrap()
    );
}

#[test]
fn actual_encoder_keeps_pending_low_surrogate_in_prelocked_iterator() {
    let mut source = LockedWide::new(OsStr::new("😀ä")).unwrap();
    locked(&source);
    assert_eq!(source.len(), 3);
    assert_eq!(source.next_unit().unwrap(), Some(0xd83d));
    locked(&source);
    let mut moved = source;
    locked(&moved);
    assert_eq!(moved.next_unit().unwrap(), Some(0xde00));
    locked(&moved);
    assert_eq!(moved.next_unit().unwrap(), Some(0x00e4));
    assert_eq!(moved.next_unit().unwrap(), None);
    assert_eq!(moved.position(), moved.len());
}
