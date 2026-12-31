#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

// Only Linux is supported (SPEC 8a rule 1): elsewhere the memory and file race protections are
// missing – better not build.
#[cfg(not(target_os = "linux"))]
compile_error!("pqkeep-openpgp: unsupported target OS (supported: Linux)");

mod pgp_candidate;
mod pgp_cert;
#[cfg(test)]
mod pgp_cert_tests;
mod pgp_encrypt;
#[cfg(test)]
mod pgp_expiry_tests;
pub mod pgp_filter;
#[cfg(test)]
mod pgp_filter_tests;
#[cfg(test)]
#[path = "../tests/pgp_fixture/mod.rs"]
#[allow(dead_code)] // shared with `tests/pgp_validity.rs`, which uses the rest
mod pgp_fixture;
mod pgp_inner;
mod pgp_io;
#[cfg(test)]
mod pgp_io_tests;
pub mod pgp_key;
#[cfg(test)]
mod pgp_key_tests;
mod pgp_literal;
mod pgp_merge;
mod pgp_revoke;
#[cfg(test)]
mod pgp_revoke_tests;
#[cfg(test)]
mod pgp_sealed_tests;
mod pgp_seipd;
mod pgp_selfsign;
mod pgp_signer;
mod pgp_validity;
#[cfg(test)]
mod pgp_validity_tests;
mod pgp_verify;

pub use pgp_cert::{dearmor, hex, load_certificate};
pub use pgp_encrypt::{pgp_encrypt_file, pgp_encrypt_sign_file};
pub use pgp_io::{
    Decrypted, MAX_VALID_DAYS, created_secs, pgp_decrypt_file, pgp_decrypt_verify_file, pgp_export,
    pgp_sign_file,
};
pub use pgp_key::{PGP_HYBRID, PGP_HYBRID_LEVEL5};
pub use pgp_merge::pgp_add_revocation;
pub use pgp_revoke::{RevocationReason, pgp_revoke};
pub use pgp_verify::{pgp_verify_file, pgp_verify_file_strict};

// Programs install the allocator themselves (see `Error::AllocatorMissing`); this one serves the unit tests only.
#[cfg(test)]
#[global_allocator]
static ALLOCATOR: secretrun::SecretAlloc = secretrun::SecretAlloc::system();
