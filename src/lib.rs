//! DE: PQKeep – Core-Bibliothek zur Erzeugung und sicheren Speicherung von
//! Post-Quanten-Schlüsseln (ML-KEM, ML-DSA) und AES-256-Schlüsseln.
//! CLI und API bauen ausschließlich auf dieser Bibliothek auf.
//!
//! EN: PQKeep – core library for generating and securely storing
//! post-quantum keys (ML-KEM, ML-DSA) and AES-256 keys.
//! The CLI and API are built exclusively on top of this library.

#![forbid(unsafe_code)]

// DE: Nur Linux ist unterstützt (SPEC 8a Regel 1, ADR Linux-Server first); Windows ist bis nach 1.0
//     eingefroren und archiviert, anderswo fehlen u. a. Sandbox und Schutz gegen Datei-Races – lieber gar
//     nicht bauen.
// EN: Only Linux is supported (SPEC 8a rule 1, ADR Linux server first); Windows is frozen until after
//     1.0 and archived, elsewhere the sandbox and file race protections are missing – better not build.
#[cfg(not(target_os = "linux"))]
compile_error!(
    "pqkeep: unsupported target OS (supported: Linux; Windows is frozen, see ADR_LINUX_SERVER_FIRST.md)"
);

#[cfg(feature = "api")]
pub mod api;
pub mod build_info;
pub mod crypto;
pub mod envelope;
pub mod error;
pub mod files;
mod fs_identity;
pub(crate) mod fs_policy;
#[cfg(all(test, target_os = "linux"))]
pub(crate) mod fs_test_switches;
mod fsutil;
pub mod hardening;
pub mod security;
pub mod sign;

pub use error::{Error, Result};

// DE: Gesperrter Heap-Bereich für AEAD (#386) braucht diesen globalen Allokator; außerhalb eines Bereichs reicht er an
//     `System` weiter. Wer das Feature abschaltet, muss `SecretAlloc` selbst setzen, sonst `Error::AllocatorMissing`.
// EN: The locked heap region for AEAD (#386) needs this global allocator; outside a region it forwards to `System`.
//     Whoever disables the feature must install `SecretAlloc` themselves, otherwise `Error::AllocatorMissing`.
#[cfg(all(feature = "secret-alloc", target_os = "linux"))]
#[global_allocator]
static ALLOCATOR: pqkeep_platform::secret_heap::SecretAlloc =
    pqkeep_platform::secret_heap::SecretAlloc;

/// DE: Version der Bibliothek (aus `Cargo.toml`).
/// EN: Library version (from `Cargo.toml`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
#[path = "envelope/fault_tests.rs"]
mod envelope_fault_tests;
#[cfg(test)]
#[path = "crypto/factor_fault_tests.rs"]
mod factor_fault_tests;
#[cfg(test)]
mod fault_fixture_tests;
#[cfg(test)]
mod fault_io_tests;
#[cfg(test)]
mod fault_scope_tests;
#[cfg(test)]
mod fault_writer_tests;
#[cfg(test)]
#[path = "files/fault_tests.rs"]
mod files_fault_tests;
#[cfg(test)]
#[path = "files/recovery_tests.rs"]
mod files_recovery_tests;

#[cfg(test)]
mod crash_driver_tests;
#[cfg(test)]
mod crash_recovery_tests;

#[cfg(test)]
mod rekey_fault_tests;

#[cfg(test)]
mod rekey_crash_tests;

#[cfg(test)]
mod locked_owner_test_support;
