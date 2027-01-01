//! The limits rise with the locked memory and return afterwards. They count for the whole process, so each test runs alone
//! in a child process.
#![allow(clippy::unwrap_used)]

use super::{Limits, MARGIN, apply, current, needed};
use crate::locked_memory::isolated_test;
use crate::secretmem_windows::{allocate, unmap};

const CHILD: &str = "SECRETRUN_WORKING_SET_CHILD";
const MIB: usize = 1 << 20;

/// Smallest working set of this process in bytes.
pub(in crate::secretmem_windows) fn minimum() -> usize {
    current().unwrap().min
}

#[test]
fn the_need_is_the_former_limit_plus_reservation_and_margin() {
    let before = Limits { min: 10, max: 20 };
    assert_eq!(needed(before, 0), Some(before));
    let min = 10 + 5 + MARGIN;
    let max = min + MARGIN;
    assert_eq!(needed(before, 5), Some(Limits { min, max }));
    let before = Limits {
        min: 10,
        max: max + 1,
    };
    assert_eq!(needed(before, 5), Some(Limits { min, max: max + 1 }));
    assert_eq!(needed(before, usize::MAX - 10), None);
    assert_eq!(needed(before, usize::MAX - 10 - MARGIN), None);
}

#[test]
fn limits_rise_and_return() {
    let name = "secretmem_windows::working_set::tests::limits_child";
    isolated_test(name, CHILD);
}

#[test]
#[ignore = "execute only in an isolated child"]
fn limits_child() {
    assert_eq!(std::env::var(CHILD).unwrap(), "1");
    let before = current().unwrap();
    assert!(before.min < MIB, "positive control: {before:?}");
    let first = allocate(8 * MIB, true).unwrap();
    let one = current().unwrap();
    assert_eq!(one.min, before.min + 8 * MIB + MARGIN);
    let second = allocate(4 * MIB, true).unwrap();
    assert_eq!(current().unwrap().min, one.min + 4 * MIB);
    unmap(first, 8 * MIB);
    assert_eq!(current().unwrap().min, before.min + 4 * MIB + MARGIN);
    unmap(second, 4 * MIB);
    assert_eq!(current().unwrap(), before);
    // A refused request leaves the limits as they were.
    assert!(allocate(1 << 46, true).is_err());
    assert_eq!(current().unwrap(), before);
}

#[test]
fn limits_of_the_program_are_kept() {
    let name = "secretmem_windows::working_set::tests::changed_limits_child";
    isolated_test(name, CHILD);
}

#[test]
#[ignore = "execute only in an isolated child"]
fn changed_limits_child() {
    assert_eq!(std::env::var(CHILD).unwrap(), "1");
    let own = [
        Limits {
            min: 64 * MIB,
            max: 128 * MIB,
        },
        Limits {
            min: 9 * MIB,
            max: 32 * MIB,
        },
    ];
    for own in own {
        let memory = allocate(8 * MIB, true).unwrap();
        // The system refuses a minimum below what is locked, so the program cannot take away that room.
        let below = Limits {
            min: 7 * MIB,
            ..own
        };
        assert!(apply(below).is_err());
        // The program changes the limits while memory is locked.
        assert_eq!(apply(own).unwrap(), own);
        // There is still room for more.
        let more = allocate(8 * MIB, true).unwrap();
        assert_eq!(current().unwrap().min, own.min + 16 * MIB + MARGIN);
        unmap(more, 8 * MIB);
        unmap(memory, 8 * MIB);
        assert_eq!(current().unwrap(), own);

        // Without a later request they stay as they are.
        let memory = allocate(8 * MIB, true).unwrap();
        let other = Limits {
            min: own.min + MIB,
            max: own.max + MIB,
        };
        assert_eq!(apply(other).unwrap(), other);
        unmap(memory, 8 * MIB);
        assert_eq!(current().unwrap(), other);
    }
}
