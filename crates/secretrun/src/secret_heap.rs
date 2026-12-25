//! Locked heap scope for sensitive calls (#384). Inside [`scope`], [`SecretAlloc`] serves every allocation of the thread
//! from its own region locked against swapping (Linux: excluded from dumps, empty in a forked child) and overwrites
//! everything used completely afterwards. The region is created per call and released again.
//! Limits: the program must install the allocator via `#[global_allocator]` (the library never does; without it
//! [`scope`] returns [`SecretHeapError::NotInstalled`]). When the region is full the allocator returns null: infallible
//! allocations abort the process, fallible ones (`try_reserve`) report the error. If an allocation from the region is
//! still alive after the call (caches, `Box::leak`, another thread), the process aborts without touching the region.
//! A panic in `f` is re-raised only with unwinding (`panic = "abort"` ends the process first). Other threads
//! and `async` (tasks switch threads) are not covered; a thread pool must be running before the first call, or its
//! setup stays alive in the region and the process aborts. The `SecretBytes` of this crate lock pages
//! themselves (registry with its own nodes, unlock on release) and do not belong in a region; it is meant for provider
//! calls whose temporaries would otherwise stay in the normal heap.
//! If another thread grows an allocation from the region, that fails (null, nothing is copied into the normal heap;
//! infallible allocations abort). Freed blocks up to 1 MiB are wiped and reused by size class (only by the region's
//! thread), so streaming readers stay bounded. Nested secret stack/heap regions of large
//! total size can fail at the lock limit (an error, never a run without lock).

use crate::secret_stack::wipe;
use std::cell::Cell;
use std::fmt;
use std::hint::black_box;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::ptr;

mod alloc;
#[path = "secret_heap_linux.rs"]
mod imp;
mod plain;
mod registry;
mod reuse;

pub use alloc::SecretAlloc;
use alloc::{Active, active, set_active};
pub use plain::Plain;

/// Smallest permitted size in KiB.
pub const MIN_KIB: usize = 64;
/// Largest permitted size in KiB.
pub const MAX_KIB: usize = 512 * 1024;

/// Failure to provide the region; the call was not executed then.
#[derive(Debug)]
pub enum SecretHeapError {
    /// Size outside [`MIN_KIB`]..=[`MAX_KIB`].
    Size,
    /// This thread already has a region.
    Nested,
    /// Too many concurrent regions in the process.
    Busy,
    /// `SecretAlloc` is not the global allocator.
    NotInstalled,
    /// Memory could not be provided.
    Map(io::Error),
    /// Memory could not be locked (no run unlocked).
    Lock(io::Error),
}

impl fmt::Display for SecretHeapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Size => f.write_str("secret heap size out of range"),
            Self::Nested => f.write_str("secret heap scope already active on this thread"),
            Self::Busy => f.write_str("too many concurrent secret heap scopes"),
            Self::NotInstalled => f.write_str("SecretAlloc is not the global allocator"),
            Self::Map(e) => write!(f, "secret heap memory unavailable: {e}"),
            Self::Lock(e) => write!(f, "secret heap could not be locked: {e}"),
        }
    }
}

impl std::error::Error for SecretHeapError {}

/// Measurements of a run (tests only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Probe {
    /// Number of allocations from the region.
    pub allocations: usize,
    /// Bytes used (including alignment).
    pub high_water: usize,
    /// Region size in KiB.
    pub arena_kib: usize,
    /// All used bytes were zero after wiping (the rest was never written).
    pub clean: bool,
}

/// Checks the size and returns bytes (page rounded).
fn size_bytes(size_kib: usize, page: usize) -> Result<usize, SecretHeapError> {
    if !(MIN_KIB..=MAX_KIB).contains(&size_kib) {
        return Err(SecretHeapError::Size);
    }
    Ok((size_kib * 1024).div_ceil(page) * page)
}

/// Runs `f` with a locked heap region; the return value must contain no pointers ([`Plain`]). A panic in `f` is
/// re-raised with a fixed message (the payload is dropped inside the region).
///
/// # Errors
/// [`SecretHeapError`], without running `f`.
pub fn scope<R: Plain>(size_kib: usize, f: impl FnOnce() -> R) -> Result<R, SecretHeapError> {
    run(size_kib, f).map(|(value, _)| value)
}

/// Like [`scope`] plus measurements (tests only).
///
/// # Errors
/// [`SecretHeapError`], without running `f`.
pub fn scope_probed<R: Plain>(
    size_kib: usize,
    f: impl FnOnce() -> R,
) -> Result<(R, Probe), SecretHeapError> {
    run(size_kib, f)
}

/// Restores `bypass` on every exit (also on panic).
struct Outside<'a>(&'a Active, bool);

impl Drop for Outside<'_> {
    fn drop(&mut self) {
        self.0.bypass.set(self.1);
    }
}

/// Runs `f` with allocations of this thread going to the inner allocator, also inside a region. For buffers that lock and
/// overwrite themselves (`SecretBytes` and relatives): they stay outside, only the provider's temporaries land in the
/// region. Outside a region it just calls `f`. A block allocated in the call may outlive the region; a block from the
/// region cannot be grown there (null).
pub fn outside<R>(f: impl FnOnce() -> R) -> R {
    let current = active();
    if current.is_null() {
        return f();
    }
    // SAFETY: `ACTIVE` points to a live `Active` of this thread, and only during `run`.
    let region = unsafe { &*current };
    let _restore = Outside(region, region.bypass.replace(true));
    f()
}

/// Reports and aborts without blocking
/// and without touching the region.
fn abort_with(message: &[u8]) -> ! {
    imp::report(message);
    std::process::abort();
}

/// Checks with a probe allocation that `SecretAlloc` is the global allocator; resets the region afterwards.
fn installed(region: &Active) -> bool {
    drop(black_box(Box::new(0u8)));
    let seen = region.allocations.get() > 0;
    region.used.set(0);
    region.allocations.set(0);
    // The probe block sits on a free list too; the stack starts over, so empty the lists.
    region.free.iter().for_each(|head| head.set(0));
    seen
}

/// Runs `f`; a panic payload is dropped inside the region, a panic while doing so aborts the process.
fn call<R>(f: impl FnOnce() -> R) -> Option<R> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(value) => Some(value),
        Err(payload) => {
            // Keep the result until the abort: dropping a second payload can panic as well.
            let result = catch_unwind(AssertUnwindSafe(|| drop(payload)));
            if result.is_err() {
                abort_with(b"secretrun heap: panic payload destructor panicked, aborting\n");
            }
            None
        }
    }
}

/// Ends the region: if anything is alive, abort without access; otherwise wipe and unregister.
fn release(region: &Active, arena: &imp::Arena, len: usize) -> Probe {
    if registry::live(region.slot) != 0 {
        abort_with(b"secretrun heap: allocation still alive after the scope, aborting\n");
    }
    let used = region.used.get();
    // SAFETY: The region is ours, `used` lies within it and is a multiple of 8 after rounding up, nothing is alive any more
    // (`live == 0`, read with Acquire) and no call is still running in it.
    unsafe { wipe(arena.base(), used.div_ceil(8) * 8) };
    let probe = Probe {
        allocations: region.allocations.get(),
        high_water: used,
        arena_kib: len / 1024,
        clean: arena.is_zero(used),
    };
    registry::unregister(region.slot);
    probe
}

fn run<R: Plain>(size_kib: usize, f: impl FnOnce() -> R) -> Result<(R, Probe), SecretHeapError> {
    if !active().is_null() {
        return Err(SecretHeapError::Nested);
    }
    let len = size_bytes(size_kib, imp::page_size()?)?;
    let arena = imp::Arena::new(len)?;
    let base = arena.base() as usize;
    let slot = registry::register(base, len).ok_or(SecretHeapError::Busy)?;
    let region = Active {
        slot,
        base,
        len,
        used: Cell::new(0),
        allocations: Cell::new(0),
        bypass: Cell::new(false),
        free: reuse::empty(),
    };
    // `ACTIVE` points to `region` only until reset below.
    set_active(&raw const region);
    if !installed(&region) {
        set_active(ptr::null());
        registry::unregister(slot);
        return Err(SecretHeapError::NotInstalled);
    }
    let outcome = call(f);
    set_active(ptr::null());
    let probe = release(&region, &arena, len);
    drop(arena);
    match outcome {
        Some(value) => Ok((value, probe)),
        None => resume_unwind(Box::new("panic inside secret heap scope")),
    }
}

#[cfg(test)]
#[path = "secret_heap_tests.rs"]
pub(crate) mod tests;
