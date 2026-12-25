//! The global allocator `SecretAlloc` and the per-thread state of the active region.

use super::{imp, registry, reuse};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ptr;

pub(super) struct Active {
    pub(super) slot: usize,
    pub(super) base: usize,
    pub(super) len: usize,
    pub(super) used: Cell<usize>,
    pub(super) allocations: Cell<usize>,
    /// Allocations go to the inner allocator (see `outside`).
    pub(super) bypass: Cell<bool>,
    /// Free lists per size class (`reuse`).
    pub(super) free: [Cell<usize>; reuse::CLASSES],
}

std::thread_local! {
    static ACTIVE: Cell<*const Active> = const { Cell::new(ptr::null()) };
}

pub(super) fn active() -> *const Active {
    ACTIVE.try_with(Cell::get).unwrap_or(ptr::null())
}

pub(super) fn set_active(region: *const Active) {
    ACTIVE.with(|a| a.set(region));
}

/// Global allocator: from the locked region while the thread has one, otherwise from the inner allocator `A`. Install
/// only via `#[global_allocator]` in a program or test:
///
/// ```
/// use secretrun::SecretAlloc;
///
/// #[global_allocator]
/// static ALLOCATOR: SecretAlloc = SecretAlloc::system();
/// # fn main() {}
/// ```
///
/// A program with its own allocator wraps it: `static A: SecretAlloc<MiMalloc> = SecretAlloc::new(MiMalloc);`.
pub struct SecretAlloc<A = System> {
    inner: A,
}

impl SecretAlloc {
    /// Uses the system allocator outside a region.
    #[must_use]
    pub const fn system() -> Self {
        Self::new(System)
    }
}

impl<A> SecretAlloc<A> {
    /// Uses `inner` outside a region.
    #[must_use]
    pub const fn new(inner: A) -> Self {
        Self { inner }
    }
}

/// Make a freed class block of the own region reusable; otherwise only count.
fn reclaim(slot: usize, address: *mut u8, layout: Layout) {
    let current = active();
    if current.is_null() {
        return;
    }
    // SAFETY: `ACTIVE` points to a live `Active` of this thread, and only during `scope`.
    let region = unsafe { &*current };
    if region.slot != slot || region.bypass.get() {
        return;
    }
    if let Some((index, size)) = reuse::class(layout) {
        reuse::give(region, index, size, address);
    }
}

fn in_region(address: *mut u8) -> Option<usize> {
    if registry::any() {
        registry::lookup(address as usize)
    } else {
        None
    }
}

// SAFETY: Allocations in the region are aligned and do not overlap: a block is zeroed and handed out again (`reuse`) only
// after the thread owning the region has freed it, the rest is overwritten only after `live == 0`;
// everything else goes to the inner allocator, which upholds the contract itself.
unsafe impl<A: GlobalAlloc> GlobalAlloc for SecretAlloc<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let current = active();
        if current.is_null() {
            // SAFETY: The preconditions of `GlobalAlloc::alloc` hold unchanged.
            return unsafe { self.inner.alloc(layout) };
        }
        // SAFETY: `ACTIVE` points to a live `Active` of this thread, and only during `scope`.
        let region = unsafe { &*current };
        if region.bypass.get() {
            // SAFETY: The preconditions of `GlobalAlloc::alloc` hold unchanged.
            return unsafe { self.inner.alloc(layout) };
        }
        // Class blocks: free list first, else the full class size with alignment 16 from the stack.
        let (size, align) = match reuse::class(layout) {
            Some((index, size)) => {
                if let Some(block) = reuse::take(region, index) {
                    region.allocations.set(region.allocations.get() + 1);
                    registry::count_alloc(region.slot);
                    return block;
                }
                (size, reuse::ALIGN)
            }
            None => (layout.size(), layout.align()),
        };
        let start = region
            .used
            .get()
            .checked_add(align - 1)
            .map(|v| v & !(align - 1));
        let end = start.and_then(|s| s.checked_add(size));
        match (start, end) {
            // Region is page aligned.
            (Some(start), Some(end)) if end <= region.len && align <= imp::MIN_PAGE => {
                region.used.set(end);
                region.allocations.set(region.allocations.get() + 1);
                registry::count_alloc(region.slot);
                (region.base + start) as *mut u8
            }
            // The panic hook allocates here for a backtrace while it holds a lock that the reaction to null needs as well:
            // null would hang the process.
            _ if std::thread::panicking() => super::abort_with(
                b"secretrun heap: region full during a panic (RUST_BACKTRACE set?), aborting\n",
            ),
            _ => ptr::null_mut(),
        }
    }

    unsafe fn dealloc(&self, address: *mut u8, layout: Layout) {
        if let Some(slot) = in_region(address) {
            registry::count_free(slot);
            reclaim(slot, address, layout);
            return;
        }
        // SAFETY: By precondition, pointer and layout come from `alloc`, and not from the region.
        unsafe { self.inner.dealloc(address, layout) };
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let current = active();
        // SAFETY: `ACTIVE` points to a live `Active` of this thread, and only during `scope`.
        if current.is_null() || unsafe { (*current).bypass.get() } {
            // SAFETY: The preconditions of `GlobalAlloc::alloc_zeroed` hold unchanged.
            return unsafe { self.inner.alloc_zeroed(layout) };
        }
        // SAFETY: The preconditions hold unchanged; the region is zeroed anyway, zeroing again stays as a safeguard.
        let block = unsafe { self.alloc(layout) };
        if !block.is_null() {
            // SAFETY: `block` was just allocated for `layout.size()` bytes.
            unsafe { ptr::write_bytes(block, 0, layout.size()) };
        }
        block
    }

    unsafe fn realloc(&self, address: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let owner = in_region(address);
        let current = active();
        if current.is_null() && owner.is_none() {
            // SAFETY: The preconditions of `GlobalAlloc::realloc` hold unchanged; the block belongs to the inner allocator.
            return unsafe { self.inner.realloc(address, layout, new_size) };
        }
        // A region block is grown only by the thread that owns its region; otherwise it would be copied into the
        // normal heap. Null keeps the old block valid (an infallible allocation aborts).
        let mine = if current.is_null() {
            None
        } else {
            // SAFETY: `ACTIVE` points to a live `Active` of this thread, and only during `scope`.
            let region = unsafe { &*current };
            (!region.bypass.get()).then_some(region.slot)
        };
        if owner.is_some_and(|slot| mine != Some(slot)) {
            return ptr::null_mut();
        }
        // SAFETY: The precondition guarantees that `new_size` and the alignment form a valid layout.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        // SAFETY: The preconditions of `alloc` hold for the new layout.
        let new_block = unsafe { self.alloc(new_layout) };
        if !new_block.is_null() {
            // SAFETY: Both blocks are valid and disjoint; at most the smaller size is copied.
            unsafe {
                ptr::copy_nonoverlapping(address, new_block, layout.size().min(new_size));
                self.dealloc(address, layout);
            }
        }
        new_block
    }
}
