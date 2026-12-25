//! age files for hybrid post-quantum keys: encrypts and decrypts files with the identity from a PQKeep key
//! container, on a locked stack and heap.

#![forbid(unsafe_code)]

// Only Linux is supported (SPEC 8a rule 1): elsewhere the memory and file race protections are
// missing – better not build.
#[cfg(not(target_os = "linux"))]
compile_error!("pqkeep-age: unsupported target OS (supported: Linux)");

// Injected faults must never reach a shipped program.
#[cfg(all(feature = "test-support", not(debug_assertions)))]
compile_error!("pqkeep-age: feature `test-support` is for tests only, not for release builds");

mod age_io;
pub mod age_key;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

pub use age_io::{age_decrypt_file, age_encrypt_file, age_import_identity};
pub use age_key::AGE_HYBRID;

// Programs install the allocator themselves (see `Error::AllocatorMissing`); this one serves the unit tests only.
#[cfg(test)]
#[global_allocator]
static ALLOCATOR: secretrun::SecretAlloc = secretrun::SecretAlloc::system();

#[cfg(test)]
mod age_io_tests;
#[cfg(test)]
mod fat_mask_tests;
#[cfg(test)]
mod fault_tests;
#[cfg(test)]
mod lattice_codec_tests;
#[cfg(test)]
#[path = "../../secretrun/tests/common/locked.rs"]
mod locked_memory;
#[cfg(test)]
mod race_tests;
#[cfg(test)]
mod source_kind_tests;
