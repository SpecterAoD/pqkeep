//! DE: #149: Härtung des eigenen Prozesses in einem eigenen Testprozess (sie ist nicht umkehrbar).
//! EN: #149: hardening of the own process in a dedicated test process (it cannot be undone).
#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[test]
fn restriction_applies_verifies_and_is_idempotent() {
    assert!(!pqkeep_platform::process_access_restricted().unwrap());
    pqkeep_platform::restrict_process_access().expect("first restriction");
    assert!(pqkeep_platform::process_access_restricted().unwrap());
    pqkeep_platform::restrict_process_access().expect("second restriction");
    // DE: Neue Threads erben die Standard-DACL. EN: New threads inherit the default DACL.
    let restricted = std::thread::spawn(pqkeep_platform::process_access_restricted)
        .join()
        .unwrap()
        .unwrap();
    assert!(restricted);
}
