//! Runs provider calls through `secretrun::hardened::run` with PQKeep's own sizes. A failed setup is an error, never
//! an unprotected run.

use secretrun::hardened::{self, HardenedError, Sizes};
use secretrun::secret_heap::{Plain, SecretHeapError};

use crate::{Error, Result};

/// AES-256-GCM (measured: about 3 KiB stack, 8 KiB heap).
pub(crate) const AEAD: Sizes = Sizes {
    stack_kib: 64,
    heap_kib: 64,
};
/// Key derivation and file processing of age and `OpenPGP`.
pub(crate) const FORMAT: Sizes = Sizes {
    stack_kib: 512,
    heap_kib: 4096,
};

/// Runs `f` hardened; without the allocator [`Error::AllocatorMissing`], otherwise [`Error::MemoryLock`].
pub(crate) fn run<R: Plain>(sizes: Sizes, f: impl FnOnce() -> R) -> Result<R> {
    hardened::run(sizes, f).map_err(|e| match e {
        HardenedError::Heap(SecretHeapError::NotInstalled) => Error::AllocatorMissing,
        _ => Error::MemoryLock,
    })
}

#[cfg(test)]
#[path = "guarded_tests.rs"]
mod tests;
