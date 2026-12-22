//! DE: Isolierte Plattform-FFI; Secret-Speicherbesitz bleibt im Root-Projekt.
//! EN: Isolated platform FFI; root retains ownership of protected secret storage.
#![deny(unsafe_op_in_unsafe_fn)]

// DE: Nur Linux auf x86_64/aarch64 ist unterstützt (SPEC 8a Regel 1, ADR Linux-Server first); die
//     Plattform-Crate verweigert den Bau wie Bibliothek und Binärdatei, auch ohne Features.
// EN: Only Linux on x86_64/aarch64 is supported (SPEC 8a rule 1, ADR Linux server first); the platform crate
//     refuses to build like the library and binary, also without features.
#[cfg(not(target_os = "linux"))]
compile_error!(
    "pqkeep-platform: unsupported target OS (supported: Linux; Windows is frozen, see ADR_LINUX_SERVER_FIRST.md)"
);
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
compile_error!(
    "pqkeep-platform: unsupported target architecture (supported: Linux x86_64/aarch64; SPEC section 8a rule 1)"
);

#[cfg(all(target_os = "linux", feature = "residue-scan"))]
pub mod stack_fixture;

#[cfg(target_os = "linux")]
mod core_limits_linux;
#[cfg(target_os = "linux")]
pub use core_limits_linux::core_limits_disabled;
#[cfg(target_os = "linux")]
mod own_group_linux;
#[cfg(target_os = "linux")]
pub use own_group_linux::own_group_is_private;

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

mod encoded_path;
pub use encoded_path::EncodedPath;
