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
pub mod security;

pub use error::{Error, Result};

// DE: Gesperrter Heap-Bereich für AEAD (#386) braucht diesen globalen Allokator; außerhalb eines Bereichs reicht er an
//     `System` weiter. Wer das Feature abschaltet, muss `SecretAlloc` selbst setzen, sonst `Error::AllocatorMissing`.
// EN: The locked heap region for AEAD (#386) needs this global allocator; outside a region it forwards to `System`.
//     Whoever disables the feature must install `SecretAlloc` themselves, otherwise `Error::AllocatorMissing`.
#[cfg(feature = "secret-alloc")]
#[global_allocator]
static ALLOCATOR: pqkeep_platform::secret_heap::SecretAlloc =
    pqkeep_platform::secret_heap::SecretAlloc;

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

#[cfg(test)]
mod locked_owner_test_support;
