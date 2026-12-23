//! DE: Tests des Eintrittspunkts; der Allokator steht in `secret_heap_tests.rs` (gleiches Testprogramm).
//! EN: Tests of the entry point; the allocator is set in `secret_heap_tests.rs` (same test program).

// DE: Tests dürfen unwrap/expect/panic nutzen. EN: Tests may use unwrap/expect/panic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::{HardenedError, Kind, run};
use crate::secret_heap::tests::silenced;
use crate::secret_heap::{self, SecretHeapError};
use std::hint::black_box;

#[test]
fn every_kind_returns_the_value() {
    for kind in [
        Kind::Aead,
        Kind::Kdf { memory_kib: 256 },
        Kind::Kem,
        Kind::Dsa,
    ] {
        assert_eq!(run(kind, || 7u32).unwrap(), 7);
    }
}

#[test]
fn heap_and_stack_are_both_in_use() {
    let sum = run(Kind::Aead, || {
        let v = black_box(vec![3u8; 1000]);
        let local = black_box([5u8; 2000]);
        v.iter().map(|b| u32::from(*b)).sum::<u32>() + u32::from(local[0])
    })
    .unwrap();
    assert_eq!(sum, 3005);
}

#[test]
fn sizes_out_of_range_fail_before_running() {
    let mut ran = false;
    let err = run(
        Kind::Kdf {
            memory_kib: usize::MAX / 4,
        },
        || ran = true,
    );
    assert!(matches!(
        err,
        Err(HardenedError::Heap(SecretHeapError::Size))
    ));
    assert!(!ran);
}

#[test]
fn the_wrapped_error_is_reachable_and_the_maximum_cost_is_refused() {
    let err = run(
        Kind::Kdf {
            memory_kib: usize::MAX,
        },
        || 1u8,
    )
    .unwrap_err();
    assert!(matches!(err, HardenedError::Heap(SecretHeapError::Size)));
    assert!(std::error::Error::source(&err).is_some());
}

#[test]
fn nested_calls_are_refused() {
    let inner = run(Kind::Aead, || {
        run(Kind::Aead, || 1u8).map_err(|_| ()).is_err()
    })
    .unwrap();
    assert!(inner);
}

#[test]
fn outside_buffers_survive_the_call() {
    let kept = run(Kind::Aead, || {
        secret_heap::outside(|| black_box(vec![9u8; 64])).len()
    })
    .unwrap();
    assert_eq!(kept, 64);
}

#[test]
fn a_panic_is_re_raised_with_the_fixed_message() {
    let caught = silenced(|| {
        std::panic::catch_unwind(|| run(Kind::Aead, || -> u8 { panic!("secret text") }))
    });
    let payload = caught.unwrap_err();
    let text = payload.downcast_ref::<&str>().copied().unwrap_or_default();
    assert_eq!(text, "panic inside secret heap scope");
}
