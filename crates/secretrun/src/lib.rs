#![doc = include_str!("../README.md")]
#![deny(unsafe_op_in_unsafe_fn)]

// Other targets refuse to build instead of running with less protection.
// Windows is being built up (#579); `secretrun_windows` is only for its tests.
#[cfg(not(any(target_os = "linux", all(windows, secretrun_windows))))]
compile_error!("secretrun: unsupported target OS (supported: Linux)");
#[cfg(any(
    all(
        target_os = "linux",
        not(any(target_arch = "x86_64", target_arch = "aarch64"))
    ),
    all(windows, not(target_arch = "x86_64"))
))]
compile_error!("secretrun: unsupported target architecture (supported: Linux x86_64/aarch64)");

#[cfg(all(test, any(target_os = "linux", windows)))]
#[path = "../tests/common/locked.rs"]
mod locked_memory;
#[cfg(any(target_os = "linux", windows))]
mod secret_buffer;
#[cfg(any(target_os = "linux", windows))]
pub use secret_buffer::{LockError, SecretBytes, SecretWorkspace};

#[cfg(target_os = "linux")]
mod clear_regs;
#[cfg(any(target_os = "linux", windows))]
mod hardened;
#[cfg(all(test, any(target_os = "linux", windows)))]
mod overlap_tests;
#[cfg(any(target_os = "linux", windows))]
// Used by `run`, which does not exist on Windows yet.
#[cfg_attr(windows, allow(dead_code))]
mod secret_heap;
#[cfg(target_os = "linux")]
mod secret_stack;
#[cfg(target_os = "linux")]
mod secretmem_linux;
#[cfg(windows)]
mod secretmem_windows;
#[cfg(any(target_os = "linux", windows))]
mod wipe;
#[cfg(target_os = "linux")]
pub use hardened::{Usage, measure, run};
/// Secret memory of the platform: `allocate`, `unmap` and `Owner`.
#[cfg(target_os = "linux")]
use secretmem_linux as mem;
#[cfg(windows)]
use secretmem_windows as mem;
#[cfg(any(target_os = "linux", windows))]
pub use {
    hardened::{Error, Limits},
    secret_heap::{Input, Plain, Public, Returned, SecretAlloc},
};
