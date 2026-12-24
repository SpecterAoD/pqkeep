//! Locked buffers for secrets, secret stack and locked heap region. The buffers and page locks contain no
//! `unsafe` code; the platform calls of stack and heap do.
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

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
#[forbid(unsafe_code)]
pub mod locked_owner_test_support;
#[cfg(target_os = "linux")]
#[forbid(unsafe_code)]
pub mod memlock;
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
    secret::SecretBytes, secret_buffer::SecretBuffer, secret_state::SecretState,
    secret_workspace::SecretWorkspace,
};

#[cfg(all(target_os = "linux", feature = "residue-scan"))]
pub mod stack_fixture;

#[cfg(all(target_os = "linux", feature = "secret-stack"))]
pub mod clear_regs;
#[cfg(all(target_os = "linux", feature = "hardened"))]
pub mod hardened;
#[cfg(all(test, target_os = "linux", feature = "secret-stack"))]
mod overlap_tests;
#[cfg(all(target_os = "linux", feature = "secret-heap"))]
pub mod secret_heap;
#[cfg(all(target_os = "linux", feature = "secret-stack"))]
pub mod secret_stack;
#[cfg(all(
    target_os = "linux",
    any(feature = "secret-heap", feature = "secret-stack")
))]
mod secretmem_linux;
#[cfg(all(
    target_os = "linux",
    any(feature = "secret-heap", feature = "secret-stack")
))]
pub use secretmem_linux::allow_without_secretmem;
