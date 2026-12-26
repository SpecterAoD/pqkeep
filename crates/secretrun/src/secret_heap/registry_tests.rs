//! An entry that is being changed must never be used: `lookup` would otherwise take a foreign block for one of a region.

#![allow(clippy::expect_used)]

use super::{REGISTRY, lookup, unregister};
use std::sync::atomic::Ordering;

/// Walks one entry through the steps of `register` and looks an address up after each.
#[test]
fn an_entry_is_used_only_when_it_is_complete() {
    const LEN: usize = 1 << 30;
    // Not a user address on Linux, so no other test can own a block there.
    const BASE: usize = usize::MAX / 2;
    let (index, slot) = REGISTRY
        .iter()
        .enumerate()
        .rev()
        .find(|(_, slot)| {
            slot.len
                .compare_exchange(0, LEN, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        })
        .expect("free entry");
    // Length set, base not yet: a program that is not position independent has its heap at low addresses.
    let without_base = lookup(1 << 20);
    slot.seq.fetch_add(1, Ordering::AcqRel);
    slot.base.store(BASE, Ordering::Release);
    let changing = lookup(BASE);
    slot.seq.fetch_add(1, Ordering::Release);
    let complete = (lookup(BASE), lookup(BASE + LEN - 1), lookup(BASE + LEN));
    super::REGIONS.fetch_add(1, Ordering::Release);
    unregister(index);
    assert_eq!(without_base, None, "entry without a base was used");
    assert_eq!(changing, None, "entry was used during a change");
    assert_eq!(complete, (Some(index), Some(index), None));
    assert_eq!(lookup(BASE), None);
}
