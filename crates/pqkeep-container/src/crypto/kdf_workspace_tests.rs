//! Check concrete Argon2 owners before private writes and after moves.
#![allow(clippy::unwrap_used)]

use crate::locked_memory::{is_locked, locked};
use argon2::Block;
use secretrun::{LockError, SecretWorkspace};
use zeroize::Zeroize;

#[test]
fn argon_block_payload_stays_locked_through_moves() {
    assert_eq!(size_of::<Block>(), 1024);
    assert_eq!(align_of::<Block>(), 64);
    let mut blocks = SecretWorkspace::<Block>::zeroed(9).unwrap();
    locked(blocks.expose());
    assert!(
        blocks
            .expose()
            .iter()
            .all(|b| b.as_ref().iter().all(|x| *x == 0))
    );
    let payload = blocks.expose().as_ptr();
    assert_eq!(payload.addr() % align_of::<Block>(), 0);
    for block in blocks.expose_mut() {
        block.as_mut().fill(17);
    }
    let mut moved = Box::new(blocks);
    assert!(std::ptr::eq(moved.expose().as_ptr(), payload));
    locked(moved.expose());
    assert!(
        moved
            .expose()
            .iter()
            .all(|b| b.as_ref().iter().all(|x| *x == 17))
    );
    // Inspect only live Block values; never read storage after release.
    moved.expose_mut().iter_mut().for_each(Zeroize::zeroize);
    assert!(
        moved
            .expose()
            .iter()
            .all(|b| b.as_ref().iter().all(|x| *x == 0))
    );
    moved.zeroize();
    assert!(moved.expose().is_empty());
    assert!(std::ptr::eq(moved.expose().as_ptr(), payload));
    assert!(is_locked(payload.addr()));
}

#[test]
fn argon_empty_and_overflow_workspaces_are_defined() {
    let blocks = SecretWorkspace::<Block>::zeroed(0).unwrap();
    assert!(blocks.expose().is_empty());
    assert!(matches!(
        SecretWorkspace::<Block>::zeroed(usize::MAX),
        Err(LockError)
    ));
}
