//! Restrict only the own test child budget; Root APIs must refuse operation.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::locked_memory::{isolated_test, locked_kib};

#[test]
fn public_gcm_operations_deny_unavailable_locks_in_bounded_child() {
    isolated_test(
        "crypto::aead::vector_tests::denial::gcm_denial_child",
        "PQKEEP_GCM_DENIAL_CHILD",
    );
}

#[test]
#[ignore = "bounded own child only"]
fn gcm_denial_child() {
    use rustix::process::{Resource, Rlimit, setrlimit};
    assert_eq!(std::env::var("PQKEEP_GCM_DENIAL_CHILD").unwrap(), "1");
    // Public runtime-generated fixture; no private owner may retain locked pages.
    let key: Vec<u8> = (0..32).map(|i| u8::try_from(i * 3 + 1).unwrap()).collect();
    let key = SecretBytes::from_slice(&key).unwrap();
    let sealed = seal(&key, b"public fixture", b"public aad").unwrap();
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
        seal(&key, b"public fixture", b"public aad"),
        Err(Error::MemoryLock)
    ));
    assert!(matches!(
        open(&key, &sealed.nonce, &sealed.ciphertext, b"public aad"),
        Err(Error::MemoryLock)
    ));
    assert_eq!(locked_kib(), 0);
}
