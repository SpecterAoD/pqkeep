//! Own test child only; refuse unavailable locks before private Argon processing.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::locked_memory::{isolated_test, locked_kib};

#[test]
fn argon_entry_points_deny_unavailable_locks_in_bounded_child() {
    isolated_test(
        "crypto::kdf::vector_tests::denial::argon_denial_child",
        "PQKEEP_ARGON_DENIAL_CHILD",
    );
}

#[test]
#[ignore = "bounded own child only"]
fn argon_denial_child() {
    use rustix::process::{Resource, Rlimit, setrlimit};
    assert_eq!(std::env::var("PQKEEP_ARGON_DENIAL_CHILD").unwrap(), "1");
    // Public generated fixture, no retained locked private owner.
    let password: Vec<u8> = (0..32).map(|i| u8::try_from(i * 7 + 1).unwrap()).collect();
    let password = SecretBytes::from_slice(&password).unwrap();
    let salt: Vec<u8> = (0..16).map(|i| u8::try_from(i * 11 + 3).unwrap()).collect();
    let params = KdfParams {
        memory_kib: MIN_MEMORY_KIB,
        iterations: 3,
        parallelism: 4,
    };
    let _ = derive(&password, &salt, &params).unwrap();
    // test-secret: pattern: fills the output buffer before the call, not a key
    let mut out = SecretBytes::from_slice(&[0xa5; 32]).unwrap();
    assert_eq!(locked_kib(), 0);
    setrlimit(
        Resource::Memlock,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .unwrap();
    assert!(matches!(
        derive(&password, &salt, &params),
        Err(Error::MemoryLock)
    ));
    assert!(matches!(
        argon2id(&password, &salt, &params, &[], &[], &mut out),
        Err(Error::MemoryLock)
    ));
    assert!(out.expose().iter().all(|byte| *byte == 0xa5));
    assert_eq!(locked_kib(), 0);
}
