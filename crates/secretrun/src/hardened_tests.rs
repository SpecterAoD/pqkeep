//! Tests of the entry point; the allocator is set in `secret_heap_tests.rs` (same test program).

// Tests may use unwrap/expect/panic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::{Error, Limits, measure, run};
use crate::SecretBytes;
use crate::secret_heap::{Public, tests::silenced};
use crate::{secret_heap, secret_stack};
use std::hint::black_box;

const SMALL: Limits = Limits::kib(64, 64);

#[test]
fn different_sizes_return_the_value() {
    for (stack_kib, heap_kib) in [(64, 64), (128, 512), (512, 4096)] {
        assert_eq!(
            run(Limits::kib(stack_kib, heap_kib), (), |()| Public(7u32)).unwrap(),
            Public(7)
        );
    }
}

#[test]
fn each_size_reaches_its_own_part() {
    let heap = Limits {
        heap_kib: secret_heap::MAX_KIB + 1,
        ..SMALL
    };
    let stack = Limits {
        stack_kib: secret_stack::MAX_KIB + 1,
        ..SMALL
    };
    let mut ran = false;
    let err = run(heap, Public(&mut ran), |Public(ran)| *ran = true).unwrap_err();
    assert!(matches!(err, Error::Size));
    let err = run(stack, Public(&mut ran), |Public(ran)| *ran = true).unwrap_err();
    assert!(matches!(err, Error::Size));
    assert!(!ran);
}

#[test]
fn heap_and_stack_are_both_in_use() {
    let sum = run(SMALL, (), |()| {
        let v = black_box(vec![3u8; 1000]);
        let local = black_box([5u8; 2000]);
        Public(v.iter().map(|b| u32::from(*b)).sum::<u32>() + u32::from(local[0]))
    })
    .unwrap();
    assert_eq!(sum, Public(3005));
}

#[test]
fn nested_calls_are_refused() {
    let inner = run(SMALL, (), |()| {
        matches!(run(SMALL, (), |()| ()), Err(Error::Nested))
    })
    .unwrap();
    assert!(inner);
}

/// A locked buffer created in the call stays outside the region and may leave through a reference passed in.
#[test]
fn a_locked_buffer_created_inside_survives_the_call() {
    let mut kept = None;
    run(SMALL, Public(&mut kept), |Public(kept)| {
        // test-secret: pattern: content of a buffer, compared after the call
        let secret = black_box([9u8; 64]);
        *kept = SecretBytes::from_slice(&secret).ok();
    })
    .unwrap();
    assert_eq!(kept.unwrap().expose(), [9; 64]);
}

#[test]
fn the_demand_of_a_call_is_measured() {
    let (len, usage) = measure(SMALL, (), |()| {
        let local = black_box([5u8; 8192]);
        Public(black_box(vec![3u8; 10_000]).len() + local.len())
    })
    .unwrap();
    assert_eq!(len, Public(18_192));
    assert!((8192..64 * 1024).contains(&usage.stack_bytes), "{usage:?}");
    assert!((10_000..64 * 1024).contains(&usage.heap_bytes), "{usage:?}");
}

#[test]
fn a_panic_is_re_raised_with_the_fixed_message() {
    let caught = silenced(|| {
        std::panic::catch_unwind(|| run(SMALL, (), |()| -> bool { panic!("secret text") }))
    });
    let payload = caught.unwrap_err();
    let text = payload.downcast_ref::<&str>().copied().unwrap_or_default();
    assert_eq!(text, "panic inside secret heap scope");
}

#[test]
fn errors_name_the_reason_and_the_cause() {
    use std::error::Error as _;
    let denied = || std::io::Error::from_raw_os_error(libc::EPERM);
    for (error, text, cause) in [
        (Error::AllocatorMissing, "global allocator", false),
        (Error::Nested, "already active", false),
        (Error::Size, "out of range", false),
        (Error::Busy, "too many", false),
        (
            Error::Map(denied()),
            "unavailable: Operation not permitted",
            true,
        ),
        (
            Error::Lock(denied()),
            "locked: Operation not permitted",
            true,
        ),
    ] {
        assert!(error.to_string().contains(text), "{error}");
        assert_eq!(error.source().is_some(), cause, "{error}");
    }
    assert!(crate::LockError.to_string().contains("could not be locked"));
}
