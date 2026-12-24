//! Core cryptography: key protection with Argon2id and AES-256-GCM.

pub mod aead;
pub(crate) mod guarded;
pub mod kdf;
mod key_algorithm;
pub mod protect;
pub mod rng;

pub use key_algorithm::KeyAlgorithm;
pub use secretrun::SecretBytes;

#[cfg(test)]
#[path = "hash_workspace_tests.rs"]
mod hash_workspace_tests;
#[cfg(test)]
#[path = "lattice_codec_tests.rs"]
mod lattice_codec_tests;
