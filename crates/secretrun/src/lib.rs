#![doc = include_str!("../README.md")]
#![deny(unsafe_op_in_unsafe_fn)]

// Other targets refuse to build instead of running with less protection.
#[cfg(not(target_os = "linux"))]
compile_error!("secretrun: unsupported target OS (supported: Linux)");
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
compile_error!("secretrun: unsupported target architecture (supported: Linux x86_64/aarch64)");

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/common/locked.rs"]
mod locked_memory;
#[cfg(target_os = "linux")]
mod secret_buffer;
#[cfg(target_os = "linux")]
pub use secret_buffer::{LockError, SecretBytes, SecretWorkspace};

#[cfg(target_os = "linux")]
mod clear_regs;
#[cfg(target_os = "linux")]
mod hardened;
#[cfg(all(test, target_os = "linux"))]
mod overlap_tests;
#[cfg(target_os = "linux")]
mod secret_heap;
#[cfg(target_os = "linux")]
mod secret_stack;
#[cfg(target_os = "linux")]
mod secretmem_linux;
#[cfg(target_os = "linux")]
mod wipe;
/// Secret memory of the platform: `allocate`, `unmap` and `Owner`.
#[cfg(target_os = "linux")]
use secretmem_linux as mem;
#[cfg(target_os = "linux")]
pub use {
    hardened::{Error, Limits, Usage, measure, run},
    secret_heap::{Input, Plain, Public, Returned, SecretAlloc},
};
