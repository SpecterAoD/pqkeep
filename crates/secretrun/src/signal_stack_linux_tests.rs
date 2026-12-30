//! When signals are blocked. A handler that starts in one of these moments would need a rare timing in `tests/signal_stack.rs`.

#![allow(clippy::unwrap_used)]

use super::{Replaced, current};
use std::{mem, ptr};

fn usr1_is_blocked() -> bool {
    // SAFETY: Only queries; the zeroed `sigset_t` is valid and writable.
    unsafe {
        let mut set: libc::sigset_t = mem::zeroed();
        libc::pthread_sigmask(libc::SIG_BLOCK, ptr::null(), &raw mut set);
        libc::sigismember(&raw const set, libc::SIGUSR1) == 1
    }
}

#[test]
fn no_handler_starts_while_the_stacks_change() {
    // Set up by `std` for every thread.
    let program = current().unwrap().unwrap();
    let mut own = vec![0u8; 64 * 1024];
    assert!(!usr1_is_blocked());

    let mut replaced = Replaced::new(own.as_mut_ptr(), own.len(), program).unwrap();
    assert!(usr1_is_blocked(), "before the change to the secret stack");
    // SAFETY: `own` is used by nothing else and lives until the end of the test.
    unsafe { replaced.enter().unwrap() };
    assert!(!usr1_is_blocked(), "during the call");
    assert_eq!(current().unwrap().unwrap().ss_sp, own.as_mut_ptr().cast());
    replaced.leave();
    assert!(usr1_is_blocked(), "until the secret stack is left");
    assert_eq!(current().unwrap().unwrap().ss_sp, program.ss_sp);
    drop(replaced);
    assert!(!usr1_is_blocked(), "afterwards");

    drop(Replaced::new(own.as_mut_ptr(), own.len(), program).unwrap());
    assert!(!usr1_is_blocked(), "without a call");
}
