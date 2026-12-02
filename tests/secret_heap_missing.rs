//! DE: Ohne `SecretAlloc` als globalen Allokator liefert der Bereich einen Fehler und führt nichts aus (#384).
//! EN: Without `SecretAlloc` as the global allocator the scope returns an error and runs nothing (#384).

// DE: Tests dürfen unwrap/expect nutzen. EN: Tests may use unwrap/expect.
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![cfg(any(target_os = "linux", windows))]

use pqkeep_platform::secret_heap::{self, SecretHeapError};

#[test]
fn a_missing_global_allocator_is_reported_and_nothing_runs() {
    let mut ran = false;
    let result = secret_heap::scope(64, || {
        ran = true;
    });
    assert!(
        matches!(result, Err(SecretHeapError::NotInstalled)),
        "{result:?}"
    );
    assert!(!ran);
}
