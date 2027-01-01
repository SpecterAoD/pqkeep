//! The entry point [`run`]: secret stack, locked heap region and register clearing in one call (#386). The heap
//! region is the inner layer: the stack pool allocates its own blocks, which would outlive the region.

#[cfg(target_os = "linux")]
use crate::{
    secret_heap::{self, Input, Returned},
    secret_stack,
};
use std::{fmt, io};

/// Sizes of the secret stack and the heap region for one [`run`], chosen by the caller from the measured demand
/// ([`measure`]) plus margin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// Stack size in KiB, 16 KiB to 8 MiB.
    pub stack_kib: usize,
    /// Heap region size in KiB, 64 KiB to 1025 MiB.
    pub heap_kib: usize,
    /// See [`Limits::allow_mlock`].
    pub mlock_allowed: bool,
}

impl Limits {
    /// Sizes in KiB; [`run`] checks them.
    #[must_use]
    pub const fn kib(stack: usize, heap: usize) -> Self {
        Self {
            stack_kib: stack,
            heap_kib: heap,
            mlock_allowed: false,
        }
    }

    /// Permits weaker memory (`mmap` + `mlock`) if `memfd_secret` is missing or its quota is insufficient. Default: off,
    /// [`run`] returns an error. That memory is still locked and excluded from dumps, but reachable through the kernel's
    /// direct map for root and kernel read bugs.
    #[must_use]
    pub const fn allow_mlock(mut self, allow: bool) -> Self {
        self.mlock_allowed = allow;
        self
    }
}

/// Setup failure; the call was not executed then.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// [`SecretAlloc`](crate::SecretAlloc) is not the global allocator.
    AllocatorMissing,
    /// This thread is already inside [`run`].
    Nested,
    /// A size in [`Limits`] is out of range.
    Size,
    /// Too many concurrent calls in the process.
    Busy,
    /// Memory could not be provided.
    Map(io::Error),
    /// Memory could not be locked (`RLIMIT_MEMLOCK`).
    Lock(io::Error),
}

impl Error {
    /// Failure of the memory mapping: an exhausted quota or another cause.
    pub(crate) fn mapping(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::OutOfMemory {
            Self::Lock(error)
        } else {
            Self::Map(error)
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AllocatorMissing => f.write_str("SecretAlloc is not the global allocator"),
            Self::Nested => f.write_str("a hardened call is already active on this thread"),
            Self::Size => f.write_str("secret stack or heap size out of range"),
            Self::Busy => f.write_str("too many concurrent hardened calls"),
            Self::Map(e) => write!(f, "secret memory unavailable: {e}"),
            Self::Lock(e) => write!(f, "secret memory could not be locked: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Map(e) | Self::Lock(e) => Some(e),
            _ => None,
        }
    }
}

/// Demand of a call, from [`measure`].
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Usage {
    /// Deepest stack use in bytes.
    pub stack_bytes: usize,
    /// Bytes taken from the heap region (reused blocks count once).
    pub heap_bytes: usize,
}

/// Runs `f` with `input` on a secret stack, with its heap allocations in a locked region, and wipes stack, region and
/// registers afterwards.
///
/// Whatever goes into the call or comes out of it is either in a buffer of this crate or marked as
/// [`Public`](crate::Public). `f` is a function or a closure that captures nothing, so it cannot bring a key along
/// unnoticed: pass a reference to a [`SecretBytes`](crate::SecretBytes), see [`Input`]. Never return a secret: write it into
/// a [`SecretBytes`](crate::SecretBytes) created before. A number or an array that is not secret leaves the call as
/// [`Public`](crate::Public), see [`Returned`].
///
/// The compiler checks the mark, not whether it is true. It also does not see secrets that `f` takes from elsewhere, such
/// as a `static` or a file.
///
/// The program must install [`SecretAlloc`](crate::SecretAlloc) as its global allocator. Buffers of this crate
/// ([`SecretBytes`](crate::SecretBytes), [`SecretWorkspace`](crate::SecretWorkspace)) have their own secret memory outside
/// the region and may outlive the call.
///
/// If the thread has an alternate signal stack, it has another one during the call, which is locked and wiped too. The
/// previous one is put back afterwards. Do not leave the call with `longjmp`: nothing would be wiped.
///
/// # Errors
/// [`Error`], without running `f`.
///
/// # Panics
/// A panic in `f` is raised again with a fixed message, after wiping. The panic hook runs before that, with the original
/// message.
///
/// # Aborts
/// The process ends if the stack overflows (guard zone), if an infallible allocation does not fit into the region, or if
/// an allocation of the call is still alive afterwards (`Box::leak`, caches, other threads). A panic in `f` ends it too if
/// the hook keeps memory: the default hook does with `RUST_BACKTRACE` set, and under `cargo test` without `--nocapture`.
///
/// This crate wipes nothing when the process ends this way, or by a panic with `panic = "abort"`.
#[cfg(target_os = "linux")]
pub fn run<I: Input, R: Returned>(limits: Limits, input: I, f: fn(I) -> R) -> Result<R, Error> {
    let mlock = limits.mlock_allowed;
    secret_stack::run(limits.stack_kib, mlock, || {
        secret_heap::scope(limits.heap_kib, mlock, || f(input)).map(|(value, _)| value)
    })?
}

/// Like [`run`], and reports the demand of `f` to choose [`Limits`]. Slower; for development and tests.
///
/// # Errors
/// As [`run`].
#[cfg(target_os = "linux")]
pub fn measure<I: Input, R: Returned>(
    limits: Limits,
    input: I,
    f: fn(I) -> R,
) -> Result<(R, Usage), Error> {
    let mlock = limits.mlock_allowed;
    let (inner, stack) = secret_stack::run_probed(limits.stack_kib, mlock, || {
        secret_heap::scope(limits.heap_kib, mlock, || f(input))
    })?;
    let (value, heap) = inner?;
    let usage = Usage {
        stack_bytes: stack.high_water,
        heap_bytes: heap.high_water,
    };
    Ok((value, usage))
}

#[cfg(all(test, target_os = "linux"))]
#[path = "hardened_tests.rs"]
mod tests;
