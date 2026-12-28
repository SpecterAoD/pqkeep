//! Without `SecretAlloc` as the global allocator a hardened call returns an error and runs nothing (#384).

// Tests may use unwrap/expect.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pqkeep_cli::Error;
use pqkeep_cli::age::age_key;
use pqkeep_cli::crypto::{aead, rng};
use secretrun::{Limits, Public, SecretBytes};

#[test]
fn a_missing_global_allocator_is_reported_and_nothing_runs() {
    let mut ran = false;
    let result = secretrun::run(Limits::kib(64, 64), Public(&mut ran), |Public(ran)| {
        *ran = true;
    });
    assert!(
        matches!(result, Err(secretrun::Error::AllocatorMissing)),
        "{result:?}"
    );
    assert!(!ran);
}

#[test]
fn the_library_refuses_and_names_the_fix() {
    let key = rng::secret(aead::KEY_LEN).unwrap();
    assert_eq!(
        aead::seal(&key, b"plaintext", b"aad").unwrap_err(),
        Error::AllocatorMissing
    );
    assert!(matches!(
        aead::open(&key, &[0; aead::NONCE_LEN], &[0; 32], b"aad"),
        Err(Error::AllocatorMissing)
    ));
    let seed = SecretBytes::from_slice(&[7; age_key::SEED_LEN]).unwrap();
    assert_eq!(
        age_key::public_from_seed(&seed).unwrap_err(),
        Error::AllocatorMissing
    );
    assert!(
        Error::AllocatorMissing
            .to_string()
            .contains("#[global_allocator]")
    );
}
