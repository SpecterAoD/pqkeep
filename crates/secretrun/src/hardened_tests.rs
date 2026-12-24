//! DE: Tests des Eintrittspunkts; der Allokator steht in `secret_heap_tests.rs` (gleiches Testprogramm).
//! EN: Tests of the entry point; the allocator is set in `secret_heap_tests.rs` (same test program).

// DE: Tests dürfen unwrap/expect/panic nutzen. EN: Tests may use unwrap/expect/panic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::{HardenedError, Sizes, run};
use crate::secret_heap::tests::silenced;
use crate::secret_heap::{self, SecretHeapError};
use crate::secret_stack::{self, SecretStackError};
use std::hint::black_box;

const SMALL: Sizes = Sizes {
    stack_kib: 64,
    heap_kib: 64,
};

#[test]
fn different_sizes_return_the_value() {
    for (stack_kib, heap_kib) in [(64, 64), (128, 512), (512, 4096)] {
        let sizes = Sizes {
            stack_kib,
            heap_kib,
        };
        assert_eq!(run(sizes, || 7u32).unwrap(), 7);
    }
}

#[test]
fn each_size_reaches_its_own_part() {
    let heap = Sizes {
        heap_kib: secret_heap::MAX_KIB + 1,
        ..SMALL
    };
    let stack = Sizes {
        stack_kib: secret_stack::MAX_KIB + 1,
        ..SMALL
    };
    let mut ran = false;
    let err = run(heap, || ran = true).unwrap_err();
    assert!(matches!(err, HardenedError::Heap(SecretHeapError::Size)));
    assert!(std::error::Error::source(&err).is_some());
    let err = run(stack, || ran = true).unwrap_err();
    assert!(matches!(err, HardenedError::Stack(SecretStackError::Size)));
    assert!(!ran);
}

#[test]
fn heap_and_stack_are_both_in_use() {
    let sum = run(SMALL, || {
        let v = black_box(vec![3u8; 1000]);
        let local = black_box([5u8; 2000]);
        v.iter().map(|b| u32::from(*b)).sum::<u32>() + u32::from(local[0])
    })
    .unwrap();
    assert_eq!(sum, 3005);
}

#[test]
fn nested_calls_are_refused() {
    let inner = run(SMALL, || run(SMALL, || 1u8).map_err(|_| ()).is_err()).unwrap();
    assert!(inner);
}

#[test]
fn outside_buffers_survive_the_call() {
    let kept = run(SMALL, || {
        secret_heap::outside(|| black_box(vec![9u8; 64])).len()
    })
    .unwrap();
    assert_eq!(kept, 64);
}

#[test]
fn a_panic_is_re_raised_with_the_fixed_message() {
    let caught =
        silenced(|| std::panic::catch_unwind(|| run(SMALL, || -> u8 { panic!("secret text") })));
    let payload = caught.unwrap_err();
    let text = payload.downcast_ref::<&str>().copied().unwrap_or_default();
    assert_eq!(text, "panic inside secret heap scope");
}
