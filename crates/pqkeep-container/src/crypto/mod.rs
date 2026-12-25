//! Core cryptography: key protection with Argon2id and AES-256-GCM.

pub mod aead;
pub mod guarded;
pub mod kdf;
mod key_algorithm;
pub mod protect;
pub mod rng;

pub use key_algorithm::KeyAlgorithm;
pub use secretrun::SecretBytes;

#[cfg(test)]
mod sha3_vector_tests;
