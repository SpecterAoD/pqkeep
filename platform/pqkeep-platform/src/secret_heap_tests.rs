//! DE: Tests des Heap-Bereichs; dieses Testprogramm setzt `SecretAlloc` als globalen Allokator.
//! EN: Tests of the heap region; this test program installs `SecretAlloc` as the global allocator.

// DE: Tests dürfen unwrap/expect/panic nutzen. EN: Tests may use unwrap/expect/panic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::{MAX_KIB, MIN_KIB, SecretAlloc, SecretHeapError, outside, scope, scope_probed};
use std::hint::black_box;
use std::sync::{Mutex, PoisonError};

#[global_allocator]
static ALLOC: SecretAlloc = SecretAlloc;

/// DE: Der Testrahmen fängt die Hook-Ausgabe in einem wachsenden Puffer ab, der im Bereich läge; darum läuft ein
/// Panic-Test mit stillem Hook, und der Hook ist prozessweit, daher eine gemeinsame Sperre für alle solchen Tests.
/// EN: The test harness captures hook output in a growing buffer that would live in the region, so a panic test runs
/// with a silent hook; the hook is process-wide, hence one shared lock for all such tests.
static HOOK: Mutex<()> = Mutex::new(());

pub(crate) fn silenced<R>(f: impl FnOnce() -> R) -> R {
    let _guard = HOOK.lock().unwrap_or_else(PoisonError::into_inner);
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let result = f();
    std::panic::set_hook(hook);
    result
}

#[test]
fn allocations_inside_the_scope_are_counted_and_wiped() {
    let (len, probe) = scope_probed(64, || {
        let mut data = vec![0xA7u8; 4096];
        black_box(&mut data);
        data.len()
    })
    .expect("scope (RLIMIT_MEMLOCK?)");
    assert_eq!(len, 4096);
    assert!(probe.allocations >= 1);
    assert!(probe.high_water >= 4096);
    assert!(probe.clean);
    assert_eq!(probe.arena_kib, 64);
}

#[test]
fn nothing_is_taken_from_the_region_outside_a_scope() {
    let (_, probe) = scope_probed(64, || 1u8).expect("scope");
    assert_eq!(probe.allocations, 0);
    assert_eq!(probe.high_water, 0);
}

#[test]
fn the_return_value_is_passed_on() {
    let value = scope(64, || {
        let text = String::from("abc").repeat(10);
        (text.len() as u64, [1u8, 2, 3])
    })
    .expect("scope");
    assert_eq!(value, (30, [1, 2, 3]));
}

#[test]
fn size_is_checked_before_the_call_runs() {
    let mut ran = false;
    for kib in [0, MIN_KIB - 1, MAX_KIB + 1] {
        let result = scope(kib, || {
            ran = true;
        });
        assert!(matches!(result, Err(SecretHeapError::Size)), "{kib}");
    }
    assert!(!ran);
}

#[test]
fn a_nested_scope_is_refused() {
    let inner = scope(64, || scope(64, || 1u8).is_err()).expect("scope");
    assert!(inner);
    assert!(scope(64, || 1u8).is_ok(), "the outer scope cleaned up");
}

#[test]
fn a_panic_is_passed_on_with_a_fixed_message_and_the_thread_recovers() {
    let caught = silenced(|| {
        std::panic::catch_unwind(|| {
            let _ = scope(64, || -> u8 { panic!("secret-text-{}", 7) });
        })
    })
    .expect_err("panic expected");
    assert_eq!(
        caught.downcast_ref::<&str>().copied(),
        Some("panic inside secret heap scope")
    );
    let (_, probe) = scope_probed(64, || 1u8).expect("scope after a panic");
    assert_eq!(probe.allocations, 0);
}

#[test]
fn memory_from_the_region_may_be_released_by_another_thread() {
    let ok = scope(256, || {
        let data = vec![1u8; 1024];
        std::thread::spawn(move || data.len()).join().unwrap() == 1024
    })
    .expect("scope");
    assert!(ok);
}

#[test]
fn growing_vectors_stay_valid_across_reallocations() {
    let sum = scope(1024, || {
        let mut data = Vec::new();
        for i in 0..20_000u32 {
            data.push(i);
        }
        data.iter().map(|&v| u64::from(v)).sum::<u64>()
    })
    .expect("scope");
    assert_eq!(sum, 199_990_000);
}

#[test]
fn concurrent_scopes_on_several_threads_do_not_interfere() {
    let threads: Vec<_> = (0..4u8)
        .map(|n| {
            std::thread::spawn(move || {
                scope(128, || {
                    let data = vec![n; 4096];
                    data.iter().all(|&b| b == n)
                })
                .expect("scope")
            })
        })
        .collect();
    for t in threads {
        assert!(t.join().unwrap());
    }
}

#[test]
fn allocations_made_outside_do_not_use_the_region_and_may_outlive_it() {
    let mut kept: Option<Vec<u8>> = None;
    let ((), probe) = scope_probed(64, || {
        let data = outside(|| vec![3u8; 8192]);
        black_box(&data);
        kept = Some(data);
    })
    .expect("scope (RLIMIT_MEMLOCK?)");
    assert_eq!(probe.allocations, 0, "nothing came from the region");
    assert_eq!(kept.unwrap().len(), 8192, "the block survived the scope");
}

#[test]
fn the_region_is_used_again_after_outside_also_after_a_panic() {
    let (_, probe) = silenced(|| {
        scope_probed(64, || {
            let _ = std::panic::catch_unwind(|| outside(|| -> u8 { panic!("inside outside") }));
            black_box(vec![1u8; 128]).len()
        })
    })
    .expect("scope");
    assert!(probe.allocations >= 1, "the region is active again");
}

#[test]
fn outside_without_a_region_just_runs_the_call() {
    assert_eq!(outside(|| 7u8), 7);
}

#[test]
fn growing_a_region_block_inside_outside_is_refused_and_works_afterwards() {
    let (grown, _) = scope_probed(256, || {
        let mut data: Vec<u8> = Vec::with_capacity(16);
        data.extend_from_slice(&[9u8; 16]);
        let (pointer, capacity) = (data.as_ptr(), data.capacity());
        let refused = outside(|| data.try_reserve_exact(4096).is_err());
        let unchanged =
            data.as_ptr() == pointer && data.capacity() == capacity && data == [9u8; 16];
        let grown_later = data.try_reserve_exact(4096).is_ok();
        refused && unchanged && grown_later
    })
    .expect("scope (RLIMIT_MEMLOCK?)");
    assert!(grown);
}

// DE: Gleichzeitig gehaltene Heap-Bereiche dürfen sich das Sperrkontingent nicht wegnehmen (#456).
// EN: Heap regions held at the same time must not take the lock quota from each other (#456).
#[test]
fn concurrent_scopes_hold_their_locked_regions_at_the_same_time() {
    let overlap = crate::overlap_tests::Overlap::default();
    let errors = overlap.run(|o| scope(128, || o.hold()).map_err(|e| e.to_string()));
    assert!(
        errors.is_empty(),
        "{} of {} concurrent scopes failed: {errors:?}",
        errors.len(),
        crate::overlap_tests::THREADS
    );
}
