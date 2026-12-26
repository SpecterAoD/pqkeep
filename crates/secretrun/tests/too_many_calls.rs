//! More concurrent calls than the library can track are refused (#98). In its own test program, because it takes all
//! slots of the process.

mod common {
    pub mod allocator;
}

use secretrun::{Error, Limits, run};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::thread::ScopedJoinHandle;

const LIMITS: Limits = Limits::kib(64, 64);
/// Documented in the README.
const CALLS: usize = 64;

#[test]
fn one_call_too_many_is_refused_without_running() {
    let (active, end) = (AtomicUsize::new(0), AtomicBool::new(false));
    let hold = || {
        active.fetch_add(1, SeqCst);
        while !end.load(SeqCst) {
            std::thread::yield_now();
        }
    };
    let mut ran = false;
    let (all_active, refused) = std::thread::scope(|threads| {
        let calls: Vec<_> = (0..CALLS)
            .map(|_| threads.spawn(|| run(LIMITS, hold)))
            .collect();
        while active.load(SeqCst) < CALLS && !calls.iter().any(ScopedJoinHandle::is_finished) {
            std::thread::yield_now();
        }
        let all_active = active.load(SeqCst) == CALLS;
        let refused = run(LIMITS, || ran = true);
        end.store(true, SeqCst);
        (all_active, refused)
    });
    assert!(all_active, "control: a permitted call was refused");
    assert!(matches!(refused, Err(Error::Busy)), "{refused:?}");
    assert!(!ran);
    assert!(run(LIMITS, || ()).is_ok(), "the slots are free again");
}
