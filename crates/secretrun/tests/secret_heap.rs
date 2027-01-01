//! Heap region (#384): copies from a call lie only in the locked region (control: hits while the call runs) and are
//! gone afterwards. A full region and allocations left behind end the process, a panic is reported. One test per file
//! for the memory part since memory is process-wide.

// Tests may use unwrap/expect.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::panic
)]

mod common;
#[path = "common/ends.rs"]
mod ends;

use common::residue::scan;
use secretrun::{Error, Limits, Public, Returned, run};
use std::hint::black_box;
use std::sync::atomic::{AtomicU8, Ordering};

const CHILD: &str = "SECRETRUN_SECRET_HEAP_CHILD";
/// 0 = start, 1 = pattern in region, 2 = measured.
static PHASE: AtomicU8 = AtomicU8::new(0);
/// Address of the copy in the region.
static COPY: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// With a time limit so that a failed worker (e.g. too small a lock limit) cannot hang the test.
fn wait_for(phase: u8) {
    let start = std::time::Instant::now();
    while PHASE.load(Ordering::Acquire) < phase {
        assert!(
            start.elapsed() < std::time::Duration::from_secs(60),
            "the worker did not reach phase {phase} (RLIMIT_MEMLOCK?)"
        );
        std::thread::yield_now();
    }
}

/// The pattern is built from numbers in the call.
fn pattern_byte(i: usize) -> u8 {
    0x5A ^ (i as u8).wrapping_mul(11)
}

fn needle() -> Vec<u8> {
    (0..16).map(|i| !pattern_byte(i)).collect()
}

#[test]
fn copies_stay_in_the_locked_region_and_are_gone_afterwards() {
    let needle = needle();
    // Positive control of the scanner: a deliberate copy in the normal heap is found outside locked pages.
    let mut control: Vec<u8> = (0..16).map(pattern_byte).collect();
    let seen = scan(&[&needle]).remove(0);
    assert!(
        seen.open >= 1,
        "the scanner does not see a normal heap copy"
    );
    #[cfg(target_os = "linux")]
    assert!(
        !common::residue::sealed_contains(control.as_ptr().addr()),
        "control: a normal heap address is not sealed"
    );
    // Overwrite before freeing.
    control.fill(0);
    drop(black_box(control));

    let worker = std::thread::spawn(|| {
        run(Limits::kib(64, 256).allow_mlock(cfg!(windows)), (), |()| {
            let data: Vec<u8> = (0..16).map(pattern_byte).collect();
            black_box(&data);
            COPY.store(data.as_ptr().addr(), Ordering::Release);
            PHASE.store(1, Ordering::Release);
            wait_for(2);
            black_box(&data);
            Public(data.len())
        })
        .expect("hardened call (RLIMIT_MEMLOCK?)")
    });
    wait_for_start();
    let during = scan(&[&needle]).remove(0);
    // While the copy is alive.
    #[cfg(target_os = "linux")]
    let inside = common::residue::sealed_contains(COPY.load(Ordering::Acquire));
    PHASE.store(2, Ordering::Release);
    assert_eq!(worker.join().unwrap(), Public(16));
    let after = scan(&[&needle]).remove(0);
    // The copy lies in a sealed memfd_secret region (#480); the scanner proves that region unreadable.
    #[cfg(target_os = "linux")]
    assert!(
        inside && during.sealed >= 1,
        "live copy not inside a sealed secret region: {during:?}"
    );
    // Windows has no such memory: the search reads the region and sees the copy in locked pages.
    #[cfg(windows)]
    assert!(during.locked >= 1, "no copy in locked pages: {during:?}");
    assert_eq!(
        during.open, 0,
        "copy outside locked pages: {:?}",
        during.places
    );
    // Only copies outside the region: it is unmapped by now. That it was wiped before is shown in
    // `src/secret_heap_tests.rs` by `requests_above_one_mib_are_not_rounded_up_and_wiped_at_the_end`.
    assert_eq!(
        after.locked + after.open,
        0,
        "copy left outside the region: {after:?}"
    );
}

fn wait_for_start() {
    wait_for(1);
}

/// A call with a small heap region; the stack has room for the panic hook.
fn small<R: Returned>(f: fn(()) -> R) -> Result<R, Error> {
    run(Limits::kib(512, 64).allow_mlock(cfg!(windows)), (), f)
}

fn child_status(test: &str, mode: &str) -> std::process::Output {
    std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD, mode)
        .output()
        .unwrap()
}

fn in_child(mode: &str) -> bool {
    std::env::var(CHILD).is_ok_and(|v| v == mode)
}

fn assert_killed(out: &std::process::Output, what: &str) {
    assert!(!out.status.success(), "{what} did not end the process");
    // Status 101 is an ordinary panic of the test harness, not a process abort.
    assert_ne!(
        out.status.code(),
        Some(101),
        "{what}: a panic, not an abort"
    );
    assert!(
        ends::crash(out.status).is_some(),
        "{what}: expected a crash, got {:?}",
        out.status
    );
}

#[test]
fn a_full_region_ends_the_process() {
    if in_child("full") {
        let _ = small(|()| Public(black_box(vec![1u8; 1 << 20]).len()));
        return;
    }
    assert_killed(
        &child_status("a_full_region_ends_the_process", "full"),
        "exhaustion",
    );
}

#[test]
fn an_allocation_left_alive_ends_the_process() {
    if in_child("leak") {
        let _ = small(|()| {
            let leaked: &'static mut u64 = Box::leak(Box::new(7u64));
            black_box(leaked);
        });
        return;
    }
    assert_killed(
        &child_status("an_allocation_left_alive_ends_the_process", "leak"),
        "a leaked allocation",
    );
}

#[test]
fn a_panic_with_the_default_hook_is_reported() {
    if in_child("panic") {
        let _ = small(|()| -> bool { panic!("boom {}", black_box(1)) });
        return;
    }
    let out = child_status("a_panic_with_the_default_hook_is_reported", "panic");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(101), "{err}");
    // The standard hook printed the message inside the region; `resume_unwind` does not call it again.
    assert!(err.contains("boom 1"), "{err}");
}

#[test]
fn an_allocation_held_by_another_thread_ends_the_process() {
    if in_child("thread") {
        let _ = small(|()| {
            let held = Box::new([7u8; 64]);
            std::thread::spawn(move || {
                black_box(&held);
                loop {
                    std::thread::park();
                }
            });
        });
        std::thread::sleep(std::time::Duration::from_secs(2));
        return;
    }
    assert_killed(
        &child_status(
            "an_allocation_held_by_another_thread_ends_the_process",
            "thread",
        ),
        "an allocation held by another thread",
    );
}

struct Bomb;

impl Drop for Bomb {
    fn drop(&mut self) {
        panic!("destructor panic");
    }
}

#[test]
fn a_panicking_payload_destructor_ends_the_process() {
    if in_child("bomb") {
        let _ = std::panic::catch_unwind(|| {
            let _ = small(|()| -> bool { std::panic::panic_any(Bomb) });
        });
        // Reachable only if the process did not abort.
        println!("still alive");
        return;
    }
    let out = child_status("a_panicking_payload_destructor_ends_the_process", "bomb");
    assert_killed(&out, "a panicking payload destructor");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("still alive"));
}

#[test]
fn growing_a_region_block_on_another_thread_fails_instead_of_copying() {
    if in_child("grow") {
        let _ = small(|()| {
            let mut data: Vec<u8> = Vec::with_capacity(8);
            data.extend_from_slice(&[7u8; 8]);
            std::thread::spawn(move || {
                data.extend_from_slice(&[1u8; 4096]);
                black_box(&data);
            })
            .join()
            .ok();
        });
        println!("still alive");
        return;
    }
    let out = child_status(
        "growing_a_region_block_on_another_thread_fails_instead_of_copying",
        "grow",
    );
    assert_killed(&out, "growing a region block on another thread");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("still alive"));
}
