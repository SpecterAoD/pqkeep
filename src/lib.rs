//! PQKeep – core library for hybrid post-quantum age and `OpenPGP` encryption with
//! passphrase-protected key containers. The CLI is built exclusively on top of this library.

#![forbid(unsafe_code)]

// Only Linux is supported (SPEC 8a rule 1): elsewhere the memory and file race protections are
// missing – better not build.
#[cfg(not(target_os = "linux"))]
compile_error!("pqkeep: unsupported target OS (supported: Linux)");

pub mod age;
pub mod hardening;
pub mod openpgp;
pub mod security;

pub use age::age_key::AGE_HYBRID;
pub use openpgp::pgp_key::PGP_HYBRID;
pub use pqkeep_container::{Error, Result, crypto, envelope, error, io, passphrase};

/// Key algorithms that PQKeep accepts in a key file, in fixed order.
pub const KEY_ALGORITHMS: [crypto::KeyAlgorithm; 2] = [AGE_HYBRID, PGP_HYBRID];

// Programs install the allocator themselves (see `Error::AllocatorMissing`); this one serves the unit tests only.
#[cfg(test)]
#[global_allocator]
static ALLOCATOR: secretrun::secret_heap::SecretAlloc = secretrun::secret_heap::SecretAlloc;

/// DE: Version der Bibliothek (aus `Cargo.toml`).
/// EN: Library version (from `Cargo.toml`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod crash_driver_tests;
#[cfg(test)]
mod crash_recovery_tests;
#[cfg(test)]
mod fault_fixture_tests;

#[cfg(test)]
mod rekey_crash_tests;
