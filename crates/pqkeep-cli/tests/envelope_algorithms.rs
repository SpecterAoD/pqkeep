//! The container only knows the description of an algorithm; it must still check every key against it.

#![allow(clippy::unwrap_used)]

mod common;

use pqkeep_cli::age::age_key;
use pqkeep_cli::crypto::{KeyAlgorithm, SecretBytes};
use pqkeep_cli::envelope::KeyFile;
use pqkeep_cli::{AGE_HYBRID, Error, PGP_HYBRID, Result};

/// A valid public key, but of another secret.
fn other_public(_: &SecretBytes) -> Result<Vec<u8>> {
    age_key::public_from_seed(&SecretBytes::from_slice(&[7; age_key::SEED_LEN])?)
}

#[test]
fn unlock_refuses_a_secret_that_does_not_belong_to_the_public_key() {
    let (file, pass) = common::key_file(AGE_HYBRID);
    let json = file.to_json().unwrap();
    let mismatch = KeyAlgorithm::new(
        AGE_HYBRID.id(),
        AGE_HYBRID.secret_len(),
        AGE_HYBRID.public_key_len(),
        other_public,
    );
    let parsed = KeyFile::from_json(&json, &[mismatch]).unwrap();
    assert_eq!(
        parsed.unlock(pass.as_ref()).err(),
        Some(Error::InvalidInput {
            field: "public_key"
        })
    );
    // Positive control: the same file opens with the real derivation.
    let parsed = KeyFile::from_json(&json, &[AGE_HYBRID]).unwrap();
    assert!(parsed.unlock(pass.as_ref()).is_ok());
}

#[test]
fn only_known_algorithms_are_accepted() {
    let (file, _) = common::key_file(AGE_HYBRID);
    let json = file.to_json().unwrap();
    for known in [&[][..], &[PGP_HYBRID][..]] {
        assert_eq!(
            KeyFile::from_json(&json, known).err(),
            Some(Error::Unsupported)
        );
    }
}

#[test]
fn rekey_preserves_every_kind_of_key() {
    for algorithm in pqkeep_cli::KEY_ALGORITHMS {
        common::rekey_fixture(algorithm).assert_rekey_keeps_identity(&pqkeep_cli::KEY_ALGORITHMS);
    }
}
