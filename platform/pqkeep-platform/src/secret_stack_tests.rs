//! DE: Tests des Geheimstacks: Rückgabe, Wipe, Pool, Größenfehler, Panic-Pfad. EN: Secret stack tests.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use super::{MAX_KIB, MIN_KIB, SecretStackError, run, run_probed, sizes};
use std::hint::black_box;
use std::panic::{AssertUnwindSafe, catch_unwind};

#[test]
fn returns_the_value_of_the_closure() {
    let base = 40u32;
    assert_eq!(run(sizes::AEAD_KIB, || base + 2).unwrap(), 42);
}

#[test]
fn used_depth_is_measured_and_the_whole_stack_is_wiped() {
    let (sum, probe) = run_probed(64, || {
        let mut buffer = [0xEEu8; 4096];
        black_box(&mut buffer);
        buffer.iter().map(|b| u32::from(*b)).sum::<u32>()
    })
    .unwrap();
    assert_eq!(sum, 0xEE * 4096);
    assert!(probe.high_water >= 4096, "high water {}", probe.high_water);
    assert!(
        probe.high_water < 64 * 1024,
        "high water {}",
        probe.high_water
    );
    assert!(probe.clean, "stack not clean after the run");
}

// DE: Nur Linux pflegt einen Pool; unter Windows entsteht je Aufruf ein neuer Fiber.
// EN: Only Linux keeps a pool; on Windows a new fiber is created per call.
#[cfg(target_os = "linux")]
#[test]
fn second_run_on_the_same_thread_reuses_the_stack() {
    run_probed(64, || 1).unwrap();
    let (_, second) = run_probed(64, || 2).unwrap();
    assert!(!second.fresh, "pooled stack was not reused");
    let (_, bigger) = run_probed(128, || 3).unwrap();
    assert!(bigger.fresh, "a bigger stack must be created");
}

#[test]
fn size_outside_the_limits_is_refused_without_running() {
    let mut ran = false;
    assert!(matches!(
        run(MIN_KIB - 1, || ran = true),
        Err(SecretStackError::Size)
    ));
    assert!(matches!(
        run(MAX_KIB + 1, || ran = true),
        Err(SecretStackError::Size)
    ));
    assert!(!ran);
}

#[test]
fn a_panic_is_re_raised_and_the_stack_is_wiped_and_usable_again() {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        run(64, || {
            let secret = [0xEEu8; 256];
            black_box(&secret);
            assert!(!black_box(true), "test panic on the secret stack");
            secret[0]
        })
    }));
    assert!(outcome.is_err(), "the panic did not come back");
    let (value, probe) = run_probed(64, || 7).unwrap();
    assert_eq!(value, 7);
    assert!(probe.clean);
}

#[test]
fn nested_runs_are_either_supported_or_refused() {
    let outcome = run(64, || run(64, || 5));
    match outcome.unwrap() {
        Ok(5) | Err(SecretStackError::Unsupported) => {}
        other => panic!("unexpected {other:?}"),
    }
}

// DE: Register, die der Aufruf mit Daten füllt, sind nach `run` leer (auch nach Panic). EN: Registers filled by the call are empty after `run`.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn vector_registers_are_cleared_after_the_run_and_after_a_panic() {
    use crate::clear_regs::tests::{REGS, dump, fill, pattern, visible};
    let wanted = pattern();
    let mut regs = [[0u8; 16]; REGS];
    run(sizes::AEAD_KIB, || fill(black_box(&wanted))).unwrap();
    dump(&mut regs);
    assert_eq!(
        visible(&regs),
        [[0u8; 16]; REGS],
        "registers not cleared after run"
    );
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let _ = run(sizes::AEAD_KIB, || {
            fill(black_box(&wanted));
            panic!("boom");
        });
    }));
    dump(&mut regs);
    // DE: Beim Abwickeln schreibt die Laufzeit eigene Werte in Register; das Muster des Aufrufs darf nicht mehr vorkommen.
    // EN: Unwinding makes the runtime write its own values into registers; the call's pattern must be gone.
    assert!(
        visible(&regs)
            .iter()
            .zip(visible(&wanted))
            .all(|(got, want)| want == [0u8; 16] || *got != want),
        "pattern left in registers after panic"
    );
}

// DE: Gleichzeitig gehaltene Sperren dürfen sich das Sperrkontingent nicht gegenseitig wegnehmen (#456).
// EN: Locks held at the same time must not take the lock quota from each other (#456).
#[test]
fn concurrent_runs_hold_their_locked_stacks_at_the_same_time() {
    let overlap = crate::overlap_tests::Overlap::default();
    let errors = overlap.run(|o| run(sizes::KEM_KIB, || o.hold()).map_err(|e| e.to_string()));
    assert!(
        errors.is_empty(),
        "{} of {} concurrent runs failed: {errors:?}",
        errors.len(),
        crate::overlap_tests::THREADS
    );
}
