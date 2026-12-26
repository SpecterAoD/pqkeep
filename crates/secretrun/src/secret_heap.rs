//! Locked heap scope for sensitive calls (#384). Inside [`scope`], [`SecretAlloc`] serves every allocation of the thread
//! from its own region locked against swapping (Linux: excluded from dumps, empty in a forked child) and overwrites
//! everything used completely afterwards. The region is created per call and released again.
//! Limits: the program must install the allocator via `#[global_allocator]` (the library never does; without it
//! [`scope`] returns [`Error::AllocatorMissing`]). When the region is full the allocator returns null: infallible
//! allocations abort the process, fallible ones (`try_reserve`) report the error. If an allocation from the region is
//! still alive after the call (caches, `Box::leak`, another thread), the process aborts without touching the region.
//! A panic in `f` is re-raised only with unwinding (`panic = "abort"` ends the process first). Other threads
//! and `async` (tasks switch threads) are not covered; a thread pool must be running before the first call, or its
//! setup stays alive in the region and the process aborts. The `SecretBytes` of this crate lock pages
//! themselves (registry with its own nodes, unlock on release) and allocate through [`outside`]; the region is meant for
//! provider calls whose temporaries would otherwise stay in the normal heap.
//! If another thread grows an allocation from the region, that fails (null, nothing is copied into the normal heap;
//! infallible allocations abort). Freed blocks up to 1 MiB are wiped and reused by size class (only by the region's
//! thread), so streaming readers stay bounded. Nested secret stack/heap regions of large
//! total size can fail at the lock limit (an error, never a run without lock).

use crate::Error;
use crate::secret_stack::wipe;
use std::cell::Cell;
use std::hint::black_box;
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
pub(crate) use imp::page_size;
pub use plain::{Plain, Public, Returned};

/// Smallest permitted size in KiB.
pub(crate) const MIN_KIB: usize = 64;
/// Largest permitted size in KiB: 1 GiB for the largest Argon2id profile, plus room for small allocations.
pub(crate) const MAX_KIB: usize = 1025 * 1024;

/// Measurements of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Probe {
    /// Number of allocations from the region.
    #[cfg(test)]
    pub allocations: usize,
    /// Bytes used (including alignment).
    pub high_water: usize,
    /// All used bytes were zero after wiping (the rest was never written).
    #[cfg(test)]
    pub clean: bool,
}

/// Checks the size and returns bytes (page rounded).
fn size_bytes(size_kib: usize, page: usize) -> Result<usize, Error> {
    if !(MIN_KIB..=MAX_KIB).contains(&size_kib) {
        return Err(Error::Size);
    }
    Ok((size_kib * 1024).div_ceil(page) * page)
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
pub(crate) fn outside<R>(f: impl FnOnce() -> R) -> R {
    let current = active();
    if current.is_null() {
        return f();
    }
    // SAFETY: `ACTIVE` points to a live `Active` of this thread, and only during `scope`.
    let region = unsafe { &*current };
    let _restore = Outside(region, region.bypass.replace(true));
    f()
}

/// Does `address` lie in the region of a running call, of any thread?
pub(crate) fn in_region(address: usize) -> bool {
    registry::any() && registry::lookup(address).is_some()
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
fn release(region: &Active, arena: &imp::Arena) -> Probe {
    if registry::live(region.slot) != 0 {
        abort_with(b"secretrun heap: allocation still alive after the scope, aborting\n");
    }
    let used = region.used.get();
    // SAFETY: The region is ours, `used` lies within it and is a multiple of 8 after rounding up, nothing is alive any more
    // (`live == 0`, read with Acquire) and no call is still running in it.
    unsafe { wipe(arena.base(), used.div_ceil(8) * 8) };
    let probe = Probe {
        #[cfg(test)]
        allocations: region.allocations.get(),
        high_water: used,
        #[cfg(test)]
        clean: arena.is_zero(used),
    };
    registry::unregister(region.slot);
    probe
}

/// Runs `f` with a locked heap region and returns its measurements; `mlock` permits weaker memory. The return value must
/// contain no pointers ([`Returned`]). A panic in `f` is re-raised with a fixed message (the payload is dropped inside the
/// region).
///
/// # Errors
/// [`Error`], without running `f`.
pub(crate) fn scope<R: Returned>(
    size_kib: usize,
    mlock: bool,
    f: impl FnOnce() -> R,
) -> Result<(R, Probe), Error> {
    if !active().is_null() {
        return Err(Error::Nested);
    }
    let len = size_bytes(size_kib, page_size()?)?;
    let arena = imp::Arena::new(len, mlock)?;
    let base = arena.base() as usize;
    let slot = registry::register(base, len).ok_or(Error::Busy)?;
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
        return Err(Error::AllocatorMissing);
    }
    let outcome = call(f);
    set_active(ptr::null());
    let probe = release(&region, &arena);
    drop(arena);
    match outcome {
        Some(value) => Ok((value, probe)),
        None => resume_unwind(Box::new("panic inside secret heap scope")),
    }
}

#[cfg(test)]
#[path = "secret_heap_tests.rs"]
pub(crate) mod tests;
