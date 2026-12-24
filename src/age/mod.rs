//! age files with the hybrid key kind.

pub(crate) mod age_io;
#[cfg(test)]
mod age_io_tests;
pub mod age_key;

pub use age_io::{age_decrypt_file, age_encrypt_file, age_import_identity};
