//! DE: Ohne `SecretAlloc` als globalen Allokator liefert der Bereich einen Fehler und führt nichts aus (#384).
//! EN: Without `SecretAlloc` as the global allocator the scope returns an error and runs nothing (#384).

// DE: Tests dürfen unwrap/expect nutzen. EN: Tests may use unwrap/expect.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pqkeep::Error;
use pqkeep::age::age_key;
use pqkeep::crypto::{aead, rng};
use secretrun::secret_heap::{self, SecretHeapError};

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

#[test]
fn the_library_refuses_and_names_the_fix() {
    let key = rng::secret(aead::KEY_LEN).unwrap();
    assert_eq!(
        aead::seal(key.expose(), b"plaintext", b"aad").unwrap_err(),
        Error::AllocatorMissing
    );
    assert!(matches!(
        aead::open(key.expose(), &[0; aead::NONCE_LEN], &[0; 32], b"aad"),
        Err(Error::AllocatorMissing)
    ));
    assert_eq!(
        age_key::public_from_seed(&[7; age_key::SEED_LEN]).unwrap_err(),
        Error::AllocatorMissing
    );
    assert!(
        Error::AllocatorMissing
            .to_string()
            .contains("#[global_allocator]")
    );
}
