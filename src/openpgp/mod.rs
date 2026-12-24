//! `OpenPGP` encryption and signatures with hybrid keys.

mod pgp_cert;
#[cfg(test)]
mod pgp_cert_tests;
pub mod pgp_filter;
#[cfg(test)]
mod pgp_filter_tests;
mod pgp_io;
#[cfg(test)]
mod pgp_io_tests;
pub mod pgp_key;
#[cfg(test)]
mod pgp_key_tests;
mod pgp_validity;
#[cfg(test)]
mod pgp_validity_tests;
mod pgp_verify;

pub use pgp_cert::{dearmor, hex, load_certificate};
pub use pgp_io::{created_secs, pgp_decrypt_file, pgp_encrypt_file, pgp_export, pgp_sign_file};
pub use pgp_verify::{pgp_verify_file, pgp_verify_file_strict};
