//! Process hardening: core dumps disabled, process not dumpable (Linux).
//! Own test file because the settings affect the whole test process.

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pqkeep_cli::hardening::harden_process;
use rustix::process::{DumpableBehavior, Resource, dumpable_behavior, getrlimit};

#[test]
fn harden_process_applies_and_is_idempotent() {
    // Not confirmed beforehand – otherwise `observe_process` would be worthless (mutation, #149).
    assert!(!pqkeep_cli::hardening::observe_process().not_dumpable);
    let first = harden_process();
    let second = harden_process();
    assert_eq!(first, second);
    assert!(first.complete(), "{first:?}");
    let core = getrlimit(Resource::Core);
    assert_eq!(core.current, Some(0));
    assert_eq!(core.maximum, Some(0));
    assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
}
