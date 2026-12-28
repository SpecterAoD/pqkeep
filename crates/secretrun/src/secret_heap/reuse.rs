//! Reuse of freed blocks in the locked region by size class (#479). A freed block is wiped completely
//! and put on its class's free list (link in its first bytes); a new request of the same class takes it,
//! wipes the link and hands it out. Only the thread owning the region reuses. Streaming readers stay
//! bounded this way.

use std::alloc::Layout;
use std::cell::Cell;
use std::ptr;

use super::alloc::Active;

/// Classes 16 B … 1 MiB (powers of two).
pub(super) const CLASSES: usize = 17;
const MIN_SHIFT: u32 = 4;
/// Highest alignment with reuse.
pub(super) const ALIGN: usize = 16;

/// Class and class size, else `None` (too large or too strongly aligned → stack).
pub(super) fn class(layout: Layout) -> Option<(usize, usize)> {
    if layout.align() > ALIGN || layout.size() == 0 {
        return None;
    }
    let size = layout
        .size()
        .max(1 << MIN_SHIFT)
        .checked_next_power_of_two()?;
    let index = usize::try_from(size.trailing_zeros().checked_sub(MIN_SHIFT)?).ok()?;
    (index < CLASSES).then_some((index, size))
}

/// Empty free lists (0 = empty, else offset + 1).
pub(super) fn empty() -> [Cell<usize>; CLASSES] {
    std::array::from_fn(|_| Cell::new(0))
}

/// Block of the class from the free list, else `None`.
pub(super) fn take(region: &Active, index: usize) -> Option<*mut u8> {
    let head = region.free[index].get();
    let offset = head.checked_sub(1)?;
    let block = (region.base + offset) as *mut u8;
    // SAFETY: The block lies in our own region, is at least 16 bytes long and starts with the link.
    let next = unsafe { block.cast::<usize>().read_unaligned() };
    // SAFETY: As above; the link is zeroed before the block is handed out.
    unsafe { block.cast::<usize>().write_unaligned(0) };
    region.free[index].set(next);
    Some(block)
}

/// Wipe a freed block and put it on the list.
pub(super) fn give(region: &Active, index: usize, size: usize, block: *mut u8) {
    let offset = (block as usize) - region.base;
    // SAFETY: The block lies entirely in our own region and was just freed.
    unsafe {
        ptr::write_bytes(block, 0, size);
        #[cfg(test)]
        super::lifecycle_probe_tests::before_link(block.addr(), size);
        block
            .cast::<usize>()
            .write_unaligned(region.free[index].get());
    }
    #[cfg(test)]
    super::lifecycle_probe_tests::after_link(block.addr(), size, region.free[index].get());
    region.free[index].set(offset + 1);
}
