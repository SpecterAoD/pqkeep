#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

// Only Linux is supported (SPEC 8a rule 1): elsewhere the memory and file race protections are
// missing – better not build.
#[cfg(not(target_os = "linux"))]
compile_error!("pqkeep: unsupported target OS (supported: Linux)");

#[cfg(target_os = "linux")]
pub use pqkeep_container::{Error, Result, crypto, envelope, error, io, passphrase};
#[cfg(target_os = "linux")]
pub use pqkeep_openpgp as openpgp;
#[cfg(target_os = "linux")]
pub use secretrun;
