//! Memory locking: secrets live in locked pages; releasing them lowers `VmLck` in /proc/self/status again. One test per
//! file because the status is process-wide.

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "common/locked.rs"]
mod locked_memory;

use locked_memory::{locked, locked_kib};
use secretrun::SecretBytes;

#[test]
fn secrets_are_locked_and_released() {
    let before = locked_kib();
    // Secret spanning 3 pages.
    let size = 3 * rustix::param::page_size();
    let secret = SecretBytes::new(vec![0x5A; size]).unwrap();
    locked(secret.expose());
    assert!(locked_kib() >= before + size as u64 / 1024, "VmLck");
    drop(secret);
    assert_eq!(locked_kib(), before);
}
