//! One entry point for sensitive calls (#386, step 2): secret stack ([`crate::secret_stack`]), locked heap region
//! ([`crate::secret_heap`]) and vector register clearing in one call. The caller chooses the sizes ([`Sizes`]).
//! The heap region is the inner layer: the stack pool allocates its own blocks, which would outlive the region. The return
//! value must be pointer-free ([`Plain`]). The program installs [`SecretAlloc`](crate::secret_heap::SecretAlloc) itself as the global allocator; without it
//! nothing runs (`NotInstalled`).

use crate::secret_heap::{self, Plain, SecretHeapError};
use crate::secret_stack::{self, SecretStackError};
use std::fmt;

/// Sizes of the secret stack and the heap region in KiB, chosen by the caller from the measured demand of its own call
/// ([`secret_stack::run_probed`], [`secret_heap::scope_probed`]) plus margin. A size out of range is an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sizes {
    /// Stack size, [`secret_stack::MIN_KIB`]..=[`secret_stack::MAX_KIB`].
    pub stack_kib: usize,
    /// Heap region size, [`secret_heap::MIN_KIB`]..=[`secret_heap::MAX_KIB`].
    pub heap_kib: usize,
}

/// Setup failure; `f` was not run then.
#[derive(Debug)]
pub enum HardenedError {
    /// Secret stack unavailable.
    Stack(SecretStackError),
    /// Heap region unavailable (also `NotInstalled`).
    Heap(SecretHeapError),
}

impl fmt::Display for HardenedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stack(e) => e.fmt(f),
            Self::Heap(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for HardenedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Stack(e) => Some(e),
            Self::Heap(e) => Some(e),
        }
    }
}

/// Runs `f` on the secret stack with a locked heap region and wipes stack, region and vector registers afterwards. A
/// panic in `f` is re-raised with a fixed message. Buffers that lock themselves belong in [`secret_heap::outside`].
///
/// # Errors
/// [`HardenedError`], without running `f`.
pub fn run<R: Plain>(sizes: Sizes, f: impl FnOnce() -> R) -> Result<R, HardenedError> {
    let inner = secret_stack::run(sizes.stack_kib, || secret_heap::scope(sizes.heap_kib, f))
        .map_err(HardenedError::Stack)?;
    inner.map_err(HardenedError::Heap)
}

#[cfg(test)]
#[path = "hardened_tests.rs"]
mod tests;
