//! Tests of the heap region; this test program installs `SecretAlloc` as the global allocator.

// Tests may use unwrap/expect/panic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::{MAX_KIB, MIN_KIB, Probe, Public, Returned, SecretAlloc, outside};
use crate::Error;
use std::hint::black_box;
use std::sync::{Mutex, PoisonError};

#[global_allocator]
static ALLOC: SecretAlloc = SecretAlloc::system();

pub(crate) fn scope_probed<R: Returned>(
    kib: usize,
    f: impl FnOnce() -> R,
) -> Result<(R, Probe), Error> {
    super::scope(kib, false, f)
}

pub(crate) fn scope<R: Returned>(kib: usize, f: impl FnOnce() -> R) -> Result<R, Error> {
    scope_probed(kib, f).map(|(value, _)| value)
}

/// The test harness captures hook output in a growing buffer that would live in the region, so a panic test runs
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
        Public(data.len())
    })
    .expect("scope (RLIMIT_MEMLOCK?)");
    assert_eq!(len, Public(4096));
    assert!(probe.allocations >= 1);
    assert!(probe.high_water >= 4096);
    assert!(probe.clean);
}

#[test]
fn nothing_is_taken_from_the_region_outside_a_scope() {
    let ((), probe) = scope_probed(64, || ()).expect("scope");
    assert_eq!(probe.allocations, 0);
    assert_eq!(probe.high_water, 0);
}

#[test]
fn the_return_value_is_passed_on() {
    let value = scope(64, || {
        let text = String::from("abc").repeat(10);
        (Public(text.len() as u64), Public([1u8, 2, 3]))
    })
    .expect("scope");
    assert_eq!(value, (Public(30), Public([1, 2, 3])));
}

#[test]
fn size_is_checked_before_the_call_runs() {
    let mut ran = false;
    for kib in [0, MIN_KIB - 1, MAX_KIB + 1] {
        let result = scope(kib, || {
            ran = true;
        });
        assert!(matches!(result, Err(Error::Size)), "{kib}");
    }
    assert!(!ran);
}

#[test]
fn a_nested_scope_is_refused() {
    let inner = scope(64, || scope(64, || ()).is_err()).expect("scope");
    assert!(inner);
    assert!(scope(64, || ()).is_ok(), "the outer scope cleaned up");
}

#[test]
fn a_panic_is_passed_on_with_a_fixed_message_and_the_thread_recovers() {
    let caught = silenced(|| {
        std::panic::catch_unwind(|| {
            let _ = scope(64, || -> bool { panic!("secret-text-{}", 7) });
        })
    })
    .expect_err("panic expected");
    assert_eq!(
        caught.downcast_ref::<&str>().copied(),
        Some("panic inside secret heap scope")
    );
    let ((), probe) = scope_probed(64, || ()).expect("scope after a panic");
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
        Public(data.iter().map(|&v| u64::from(v)).sum::<u64>())
    })
    .expect("scope");
    assert_eq!(sum, Public(199_990_000));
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
    let ((), probe) = silenced(|| {
        scope_probed(64, || {
            let _ = std::panic::catch_unwind(|| outside(|| -> u8 { panic!("inside outside") }));
            black_box(vec![1u8; 128]);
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

// Heap regions held at the same time must not take the lock quota from each other (#456).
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

/// Streaming pattern (allocate → use → free) stays bounded within the region (#479).
#[test]
fn freed_blocks_are_reused_so_streaming_stays_bounded() {
    let ok = scope(MIN_KIB, || {
        let layout = std::alloc::Layout::from_size_align(16_416, 8).unwrap();
        (0..1000).all(|_| {
            // SAFETY: The layout is valid and not empty; the block is freed again at once.
            let block = unsafe { std::alloc::alloc(layout) };
            if block.is_null() {
                return false;
            }
            // SAFETY: `block` is allocated for `layout`.
            unsafe {
                block.write_bytes(0x5a, layout.size());
                std::alloc::dealloc(block, layout);
            }
            true
        })
    })
    .unwrap();
    assert!(
        ok,
        "1000 × 16 KiB must fit a small region when freed blocks are reused"
    );
}

/// A reused block is wiped (positive control: before the release it holds the pattern).
#[test]
fn a_reused_block_is_wiped_before_it_is_handed_out() {
    let (same, Public(before), after) = scope(MIN_KIB, || {
        let layout = std::alloc::Layout::from_size_align(64, 8).unwrap();
        // SAFETY: Valid layout; blocks are written and read only within their size.
        unsafe {
            let first = std::alloc::alloc(layout);
            first.write_bytes(0xa5, 64);
            let before = *first.add(17);
            std::alloc::dealloc(first, layout);
            let second = std::alloc::alloc(layout);
            let after = (0..64).all(|i| *second.add(i) == 0);
            std::alloc::dealloc(second, layout);
            (first == second, Public(before), after)
        }
    })
    .unwrap();
    assert_eq!(before, 0xa5, "positive control");
    assert!(same, "the freed block of the same class is reused");
    assert!(after, "a reused block is handed out wiped");
}

/// Different size classes are not mixed.
#[test]
fn different_size_classes_are_kept_apart() {
    let distinct = scope(MIN_KIB, || {
        let small = std::alloc::Layout::from_size_align(100, 8).unwrap();
        let large = std::alloc::Layout::from_size_align(4000, 8).unwrap();
        // SAFETY: Valid layouts; every block is freed with its layout.
        unsafe {
            let a = std::alloc::alloc(small);
            std::alloc::dealloc(a, small);
            let b = std::alloc::alloc(large);
            let distinct = a != b;
            std::alloc::dealloc(b, large);
            distinct
        }
    })
    .unwrap();
    assert!(
        distinct,
        "a 4000-byte request must not reuse a 100-byte block"
    );
}

/// `alloc`/`dealloc` with a fixed layout in the region.
fn raw(size: usize, align: usize) -> (std::alloc::Layout, *mut u8) {
    let layout = std::alloc::Layout::from_size_align(size, align).unwrap();
    // SAFETY: Valid layout with size > 0.
    let block = unsafe { std::alloc::alloc(layout) };
    assert!(!block.is_null());
    (layout, block)
}

fn free((layout, block): (std::alloc::Layout, *mut u8)) {
    // SAFETY: `block` comes from `raw` with exactly this layout.
    unsafe { std::alloc::dealloc(block, layout) };
}

/// Over-aligned keep alignment.
#[test]
fn over_aligned_blocks_keep_their_alignment() {
    let aligned = scope(MIN_KIB, || {
        let small = raw(16, 8);
        let wide = raw(48, 64);
        let ok = (wide.1 as usize).is_multiple_of(64);
        free(wide);
        let again = raw(48, 64);
        let ok = ok && (again.1 as usize).is_multiple_of(64);
        free(again);
        free(small);
        ok
    })
    .unwrap();
    assert!(aligned);
}

/// Small and 16-aligned are reused.
#[test]
fn small_and_sixteen_aligned_blocks_are_reused() {
    let reused = scope(MIN_KIB, || {
        [(8, 1), (32, 16)].iter().all(|&(size, align)| {
            let first = raw(size, align);
            let address = first.1;
            free(first);
            let second = raw(size, align);
            let same = second.1 == address;
            free(second);
            same
        })
    })
    .unwrap();
    assert!(reused);
}

/// Largest class is 1 MiB; a larger block is wiped only at the end of the call.
#[test]
fn requests_above_one_mib_are_not_rounded_up_and_wiped_at_the_end() {
    let size = (1 << 20) + 16;
    let ((), probe) = scope_probed(4096, || {
        let block = raw(size, 8);
        // SAFETY: The block has `size` bytes.
        unsafe { block.1.write_bytes(0xA7, size) };
        free(block);
    })
    .unwrap();
    assert!(probe.high_water >= size, "positive control");
    assert!(probe.high_water < (1 << 20) + 4096, "{}", probe.high_water);
    assert!(probe.clean);
}

/// Reuse at a later offset.
#[test]
fn a_block_at_a_later_offset_is_reused_at_its_address() {
    let same = scope(MIN_KIB, || {
        let first = raw(64, 8);
        let second = raw(64, 8);
        let address = second.1;
        free(second);
        let third = raw(64, 8);
        let same = third.1 == address && third.1 != first.1;
        free(third);
        free(first);
        same
    })
    .unwrap();
    assert!(same);
}

/// A block of another region freed on a thread with its own region is never handed out there.
#[test]
fn a_block_of_another_region_is_never_reused_by_the_freeing_thread() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
    static ADDRESS: AtomicUsize = AtomicUsize::new(0);
    static DONE: AtomicBool = AtomicBool::new(false);
    let layout = std::alloc::Layout::from_size_align(64, 8).unwrap();
    let owner = std::thread::spawn(move || {
        scope(MIN_KIB, || {
            ADDRESS.store(raw(64, 8).1 as usize, SeqCst);
            while !DONE.load(SeqCst) {
                std::hint::spin_loop();
            }
        })
        .unwrap();
    });
    let foreign = scope(MIN_KIB, || {
        while ADDRESS.load(SeqCst) == 0 {
            std::hint::spin_loop();
        }
        let address = ADDRESS.load(SeqCst) as *mut u8;
        free((layout, address));
        let own = raw(64, 8);
        let foreign = own.1 == address;
        free(own);
        foreign
    })
    .unwrap();
    DONE.store(true, SeqCst);
    owner.join().unwrap();
    assert!(
        !foreign,
        "the freed foreign block was handed out by another region"
    );
}
