//! Key container of PQKeep: a private key, encrypted with Argon2id and AES-256-GCM under a passphrase, in a JSON
//! file that is written atomically. It knows neither age nor `OpenPGP`; they describe their keys with a
//! [`crypto::KeyAlgorithm`].

#![forbid(unsafe_code)]

// Only Linux is supported (SPEC 8a rule 1): elsewhere the memory and file race protections are
// missing – better not build.
#[cfg(not(target_os = "linux"))]
compile_error!("pqkeep-container: unsupported target OS (supported: Linux)");

// Injected faults must never reach a shipped program.
#[cfg(all(feature = "test-support", not(debug_assertions)))]
compile_error!(
    "pqkeep-container: feature `test-support` is for tests only, not for release builds"
);

pub mod crypto;
pub mod envelope;
pub mod error;
mod fs_identity;
mod fs_policy;
mod fsutil;
pub mod io;
mod own_group;
pub mod passphrase;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

pub use error::{Error, Result};

// Programs install the allocator themselves (see `Error::AllocatorMissing`); this one serves the unit tests only.
#[cfg(test)]
#[global_allocator]
static ALLOCATOR: secretrun::SecretAlloc = secretrun::SecretAlloc::system();

#[cfg(test)]
#[path = "envelope/fault_tests.rs"]
mod envelope_fault_tests;
#[cfg(test)]
mod fault_scope_tests;
#[cfg(test)]
#[path = "../../secretrun/tests/common/locked.rs"]
mod locked_memory;
#[cfg(test)]
mod rekey_fault_tests;
