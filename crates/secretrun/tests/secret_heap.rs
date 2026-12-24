//! DE: Heap-Bereich (#384): Kopien aus einem Aufruf liegen nur im gesperrten Bereich (Kontrolle: Treffer, solange der
//! Aufruf läuft) und sind danach weg. Voll gelaufene Bereiche und liegen gebliebene Zuweisungen beenden den Prozess,
//! ein Panic wird gemeldet. Ein Test pro Datei für den Speicherteil, da der Speicher prozessweit ist.
//! EN: Heap region (#384): copies from a call lie only in the locked region (control: hits while the call runs) and are
//! gone afterwards. A full region and allocations left behind end the process, a panic is reported. One test per file
//! for the memory part since memory is process-wide.

// DE: Tests dürfen unwrap/expect nutzen. EN: Tests may use unwrap/expect.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::panic
)]

mod common;

use common::residue::scan;
use secretrun::secret_heap;
use secretrun::secret_stack;
use std::hint::black_box;
use std::os::unix::process::ExitStatusExt;
use std::sync::atomic::{AtomicU8, Ordering};

const CHILD: &str = "SECRETRUN_SECRET_HEAP_CHILD";
/// DE: 0 = Start, 1 = Muster liegt im Bereich, 2 = Messung fertig. EN: 0 = start, 1 = pattern in region, 2 = measured.
static PHASE: AtomicU8 = AtomicU8::new(0);
/// DE/EN: Adresse der Kopie im Bereich / address of the copy in the region.
static COPY: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// DE: Mit Zeitgrenze, damit ein gescheiterter Worker (etwa zu kleines Sperrlimit) den Test nicht hängen lässt.
/// EN: With a time limit so that a failed worker (e.g. too small a lock limit) cannot hang the test.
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

/// DE: Das Muster entsteht erst im Aufruf aus Zahlen, nie als Feld im Programm. EN: The pattern is built from numbers in the call.
fn pattern_byte(i: usize) -> u8 {
    0x5A ^ (i as u8).wrapping_mul(11)
}

fn needle() -> Vec<u8> {
    (0..16).map(|i| !pattern_byte(i)).collect()
}

#[test]
fn copies_stay_in_the_locked_region_and_are_gone_afterwards() {
    let needle = needle();
    // DE: Positivkontrolle des Suchers: eine absichtliche Kopie im normalen Heap wird außerhalb gesperrter Seiten gefunden.
    // EN: Positive control of the scanner: a deliberate copy in the normal heap is found outside locked pages.
    let mut control: Vec<u8> = (0..16).map(pattern_byte).collect();
    let seen = scan(&[&needle]).remove(0);
    assert!(
        seen.open >= 1,
        "the scanner does not see a normal heap copy"
    );
    assert!(
        !common::residue::sealed_contains(control.as_ptr().addr()),
        "control: a normal heap address is not sealed"
    );
    // DE: Vor dem Freigeben überschreiben, sonst bliebe die Kontrolle als Rest im Heap. EN: Overwrite before freeing.
    control.fill(0);
    drop(black_box(control));

    let worker = std::thread::spawn(|| {
        secret_stack::run(64, || {
            secret_heap::scope(256, || {
                let data: Vec<u8> = (0..16).map(pattern_byte).collect();
                black_box(&data);
                COPY.store(data.as_ptr().addr(), Ordering::Release);
                PHASE.store(1, Ordering::Release);
                wait_for(2);
                black_box(&data);
                data.len()
            })
            .expect("heap scope (RLIMIT_MEMLOCK?)")
        })
        .expect("secret stack")
    });
    wait_for_start();
    let during = scan(&[&needle]).remove(0);
    // DE/EN: Solange die Kopie lebt / while the copy is alive.
    let inside = common::residue::sealed_contains(COPY.load(Ordering::Acquire));
    PHASE.store(2, Ordering::Release);
    assert_eq!(worker.join().unwrap(), 16);
    let after = scan(&[&needle]).remove(0);
    // DE: Die Kopie liegt in einem versiegelten memfd_secret-Bereich (#480); der Sucher weist dessen Unlesbarkeit nach.
    // EN: The copy lies in a sealed memfd_secret region (#480); the scanner proves that region unreadable.
    assert!(
        inside,
        "live copy not inside a sealed secret region: {during:?}"
    );
    assert!(during.sealed >= 1, "no sealed region seen: {during:?}");
    assert_eq!(
        during.open, 0,
        "copy outside locked pages: {:?}",
        during.places
    );
    assert_eq!(after.locked + after.open, 0, "copy left behind: {after:?}");
}

fn wait_for_start() {
    wait_for(1);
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
    // DE: Status 101 ist eine gewöhnliche Panic des Testrahmens, kein Prozessabbruch.
    // EN: Status 101 is an ordinary panic of the test harness, not a process abort.
    assert_ne!(
        out.status.code(),
        Some(101),
        "{what}: a panic, not an abort"
    );
    assert!(
        out.status.signal().is_some(),
        "{what}: expected termination by a signal, got {:?}",
        out.status
    );
}

#[test]
fn a_full_region_ends_the_process() {
    if in_child("full") {
        let _ = secret_heap::scope(64, || black_box(vec![1u8; 1 << 20]).len());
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
        let _ = secret_heap::scope(64, || {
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
        let _ = secret_heap::scope(64, || -> u8 { panic!("boom {}", black_box(1)) });
        return;
    }
    let out = child_status("a_panic_with_the_default_hook_is_reported", "panic");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(101), "{err}");
    // DE: Die Meldung kam im Bereich vom Standard-Hook; `resume_unwind` ruft ihn nicht noch einmal.
    // EN: The standard hook printed the message inside the region; `resume_unwind` does not call it again.
    assert!(err.contains("boom 1"), "{err}");
}

#[test]
fn an_allocation_held_by_another_thread_ends_the_process() {
    if in_child("thread") {
        let _ = secret_heap::scope(64, || {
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
            let _ = secret_heap::scope(64, || -> u8 { std::panic::panic_any(Bomb) });
        });
        // DE: Nur erreichbar, wenn der Prozess nicht abbrach. EN: Reachable only if the process did not abort.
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
        let _ = secret_heap::scope(64, || {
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
