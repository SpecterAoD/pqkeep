//! What a call leaves in the general and x87/MMX registers: filled inside `run`, read directly after it. The vector
//! registers have their own tests in `src/clear_regs_tests.rs`.

// Tests may use unwrap/expect/panic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common {
    pub mod allocator;
    pub mod registers;
}

use common::registers::{GENERAL, after, fill};
use secretrun::{Limits, run};

const LIMITS: Limits = Limits::kib(64, 64).allow_mlock(cfg!(windows));

extern "C" fn in_run() {
    if run(LIMITS, (), |()| fill()).is_err() {
        std::process::abort();
    }
}

extern "C" fn in_run_with_panic() {
    let outcome = std::panic::catch_unwind(|| {
        run(LIMITS, (), |()| {
            fill();
            // Without the panic hook, which would overwrite most registers.
            if std::hint::black_box(true) {
                std::panic::resume_unwind(Box::new(()));
            }
        })
    });
    if outcome.is_ok() {
        std::process::abort();
    }
}

/// Control: the same reading finds the value in every register if nothing clears them.
#[test]
fn without_run_the_value_is_found_in_every_register() {
    let found = after(fill);
    assert!(
        GENERAL.iter().all(|name| found.contains(name)),
        "general: {found:?}"
    );
    #[cfg(target_arch = "x86_64")]
    assert_eq!(found.iter().filter(|name| **name == "x87").count(), 8);
}

#[test]
fn no_general_or_x87_register_holds_the_value_after_run() {
    let found = after(in_run);
    assert!(found.is_empty(), "left after run: {found:?}");
}

#[test]
fn no_general_or_x87_register_holds_the_value_after_a_panic() {
    let found = after(in_run_with_panic);
    assert!(found.is_empty(), "left after a panic: {found:?}");
}
