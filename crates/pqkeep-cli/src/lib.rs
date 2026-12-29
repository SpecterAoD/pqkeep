//! PQKeep – core library for hybrid post-quantum age and `OpenPGP` encryption with
//! passphrase-protected key containers. The CLI is built exclusively on top of this library.

#![forbid(unsafe_code)]

// Only Linux is supported (SPEC 8a rule 1): elsewhere the memory and file race protections are
// missing – better not build.
#[cfg(not(target_os = "linux"))]
compile_error!("pqkeep: unsupported target OS (supported: Linux)");

pub mod hardening;
pub mod security;

pub use pqkeep_age::{self as age, AGE_HYBRID};
pub use pqkeep_container::{Error, Result, crypto, envelope, error, io, passphrase};
pub use pqkeep_openpgp::{self as openpgp, PGP_HYBRID, PGP_HYBRID_LEVEL5};

/// Key algorithms that PQKeep accepts in a key file, in fixed order.
pub const KEY_ALGORITHMS: [crypto::KeyAlgorithm; 3] = [AGE_HYBRID, PGP_HYBRID, PGP_HYBRID_LEVEL5];

// Programs install the allocator themselves (see `Error::AllocatorMissing`); this one serves the unit tests only.
#[cfg(test)]
#[global_allocator]
static ALLOCATOR: secretrun::SecretAlloc = secretrun::SecretAlloc::system();

/// Library version (from `Cargo.toml`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod crash_driver_tests;
#[cfg(test)]
mod crash_recovery_tests;
#[cfg(test)]
#[path = "../../secretrun/tests/common/locked.rs"]
mod locked_memory;
#[cfg(test)]
mod rekey_crash_tests;
