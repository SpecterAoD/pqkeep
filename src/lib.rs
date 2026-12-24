//! PQKeep – core library for hybrid post-quantum age and `OpenPGP` encryption with
//! passphrase-protected key containers. The CLI is built exclusively on top of this library.

#![forbid(unsafe_code)]

// Only Linux is supported (SPEC 8a rule 1): elsewhere the sandbox and file race protections are
// missing – better not build.
#[cfg(not(target_os = "linux"))]
compile_error!("pqkeep: unsupported target OS (supported: Linux)");

pub mod age;
pub mod build_info;
pub mod crypto;
pub mod envelope;
pub mod error;
mod fs_identity;
pub(crate) mod fs_policy;
#[cfg(test)]
pub(crate) mod fs_test_switches;
mod fsutil;
pub mod hardening;
pub mod io;
pub mod openpgp;
mod own_group;
pub mod security;

pub use crypto::age_key::AGE_HYBRID;
pub use crypto::pgp_key::PGP_HYBRID;
pub use error::{Error, Result};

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
#[path = "envelope/fault_tests.rs"]
mod envelope_fault_tests;
#[cfg(test)]
mod fault_fixture_tests;
#[cfg(test)]
mod fault_io_tests;
#[cfg(test)]
mod fault_scope_tests;
#[cfg(test)]
mod fault_writer_tests;

#[cfg(test)]
mod rekey_fault_tests;

#[cfg(test)]
mod rekey_crash_tests;
