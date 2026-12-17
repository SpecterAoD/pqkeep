//! DE: #149: Härtung des eigenen Prozesses in einem eigenen Testprozess (sie ist nicht umkehrbar).
//! EN: #149: hardening of the own process in a dedicated test process (it cannot be undone).
#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pqkeep_platform::{
    current_thread_access_restricted, process_access_restricted, restrict_process_access,
};

#[test]
fn restriction_applies_verifies_and_is_idempotent() {
    assert!(!process_access_restricted().unwrap());
    assert!(!current_thread_access_restricted().unwrap());
    restrict_process_access().expect("first restriction");
    assert!(process_access_restricted().unwrap());
    assert!(current_thread_access_restricted().unwrap());
    restrict_process_access().expect("second restriction");
    // DE: Bekannte Lücke (#149 PR 1b): später erzeugte Threads behalten die Standard-DACL. Kippt dieser
    // Test, ist PR 1b umgesetzt und die Erwartung umzudrehen.
    // EN: Known gap (#149 PR 1b): threads created later keep the default DACL. If this flips, PR 1b is
    // done and the expectation must be inverted.
    let later = std::thread::spawn(current_thread_access_restricted)
        .join()
        .unwrap()
        .unwrap();
    assert!(!later, "later threads are not yet restricted (#149 PR 1b)");
    // DE: Kindprozesse lassen sich weiter starten. EN: Child processes can still be started.
    let status = std::process::Command::new("cmd")
        .args(["/c", "exit 5"])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(5));
}
