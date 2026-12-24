//! age files with the hybrid key kind.

pub(crate) mod age_io;
#[cfg(test)]
mod age_io_tests;
pub mod age_key;
#[cfg(test)]
mod fat_mask_tests;
#[cfg(test)]
mod fault_tests;
#[cfg(test)]
mod lattice_codec_tests;
#[cfg(test)]
mod race_tests;
#[cfg(test)]
mod source_kind_tests;

pub use age_io::{age_decrypt_file, age_encrypt_file, age_import_identity};
