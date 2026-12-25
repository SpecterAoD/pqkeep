//! Shared helpers of the container tests. Passphrases are generated at runtime (no secrets in the repo).
#![allow(dead_code)]

#[path = "../../../secretrun/tests/common/allocator.rs"]
mod allocator;
pub mod rekey;

use pqkeep_container::crypto::rng;
use pqkeep_container::envelope::KeyFile;
use pqkeep_container::test_support::fixture::{self, KEY, TestPassphrase, new_passphrase};

/// Random bytes as KDF input (48 hex characters).
pub fn random_secret() -> Vec<u8> {
    let raw = rng::array::<24>().unwrap();
    hex::encode(raw).into_bytes()
}

/// Key file with the smallest KDF parameters and its passphrase.
pub fn key_file() -> (KeyFile, TestPassphrase) {
    let pass = new_passphrase();
    (fixture::key_file(&pass, KEY), pass)
}

/// Rekey fixture with the test key kind.
pub fn rekey_fixture() -> rekey::Fixture<TestPassphrase> {
    rekey::Fixture::new(KEY, new_passphrase(), new_passphrase())
}
