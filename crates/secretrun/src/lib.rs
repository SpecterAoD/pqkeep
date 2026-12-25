//! Locked buffers for secrets, secret stack and locked heap region. The buffers contain no
//! `unsafe` code; the platform calls of page lock, stack and heap do.
#![deny(unsafe_op_in_unsafe_fn)]

// Only Linux on x86_64/aarch64 is supported (SPEC 8a rule 1); the platform crate refuses to build like
// the library and binary, also without features.
#[cfg(not(target_os = "linux"))]
compile_error!("secretrun: unsupported target OS (supported: Linux)");
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
compile_error!(
    "secretrun: unsupported target architecture (supported: Linux x86_64/aarch64; SPEC section 8a rule 1)"
);

#[cfg(all(test, target_os = "linux"))]
#[path = "../tests/common/locked.rs"]
mod locked_memory;
#[cfg(target_os = "linux")]
#[forbid(unsafe_code)]
mod memlock;
#[cfg(target_os = "linux")]
mod page_lock;
#[cfg(target_os = "linux")]
#[forbid(unsafe_code)]
mod secret;
#[cfg(target_os = "linux")]
#[forbid(unsafe_code)]
mod secret_buffer;
#[cfg(all(test, target_os = "linux"))]
mod secret_buffer_tests;
#[cfg(target_os = "linux")]
#[forbid(unsafe_code)]
mod secret_state;
#[cfg(target_os = "linux")]
#[forbid(unsafe_code)]
mod secret_workspace;
#[cfg(target_os = "linux")]
pub use {
    memlock::LockError, secret::SecretBytes, secret_state::SecretState,
    secret_workspace::SecretWorkspace,
};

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
pub use {
    hardened::{Error, Limits, Usage, measure, run},
    secret_heap::{Plain, SecretAlloc},
};
