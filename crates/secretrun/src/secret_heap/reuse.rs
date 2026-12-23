//! DE: Wiederverwendung freigegebener Blöcke im gesperrten Bereich nach Größenklassen (#479). Ein
//!     freigegebener Block wird vollständig genullt und in die Freiliste seiner Klasse gelegt (Verkettung
//!     in den ersten Bytes); eine neue Anforderung derselben Klasse nimmt ihn, nullt die Verkettung und gibt
//!     ihn heraus. Nur der Thread, dem der Bereich gehört, verwendet wieder. So bleiben Streaming-Leser
//!     (anfordern → nutzen → freigeben) im Bereich begrenzt.
//! EN: Reuse of freed blocks in the locked region by size class (#479). A freed block is wiped completely
//!     and put on its class's free list (link in its first bytes); a new request of the same class takes it,
//!     wipes the link and hands it out. Only the thread owning the region reuses. Streaming readers stay
//!     bounded this way.

use std::alloc::Layout;
use std::cell::Cell;
use std::ptr;

use super::alloc::Active;

/// DE/EN: Klassen 16 B … 1 MiB (Zweierpotenzen) / classes 16 B … 1 MiB (powers of two).
pub(super) const CLASSES: usize = 17;
const MIN_SHIFT: u32 = 4;
/// DE/EN: Höchste Ausrichtung mit Wiederverwendung / highest alignment with reuse.
pub(super) const ALIGN: usize = 16;

/// DE: Klasse und Klassengröße, sonst `None` (zu groß oder zu stark ausgerichtet → Stapel).
/// EN: Class and class size, else `None` (too large or too strongly aligned → stack).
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

/// DE: Leere Freilisten (0 = leer, sonst Versatz + 1). EN: Empty free lists (0 = empty, else offset + 1).
pub(super) fn empty() -> [Cell<usize>; CLASSES] {
    std::array::from_fn(|_| Cell::new(0))
}

/// DE: Block der Klasse aus der Freiliste, sonst `None`. EN: Block of the class from the free list, else `None`.
pub(super) fn take(region: &Active, index: usize) -> Option<*mut u8> {
    let head = region.free[index].get();
    let offset = head.checked_sub(1)?;
    let block = (region.base + offset) as *mut u8;
    // SAFETY: Der Block liegt im eigenen Bereich, ist mindestens 16 Byte groß und trägt vorn die Verkettung.
    let next = unsafe { block.cast::<usize>().read_unaligned() };
    // SAFETY: wie oben; die Verkettung wird vor der Herausgabe genullt.
    unsafe { block.cast::<usize>().write_unaligned(0) };
    region.free[index].set(next);
    Some(block)
}

/// DE: Freigegebenen Block nullen und einreihen. EN: Wipe a freed block and put it on the list.
pub(super) fn give(region: &Active, index: usize, size: usize, block: *mut u8) {
    let offset = (block as usize) - region.base;
    // SAFETY: Der Block liegt vollständig im eigenen Bereich und wurde eben freigegeben.
    unsafe {
        ptr::write_bytes(block, 0, size);
        block
            .cast::<usize>()
            .write_unaligned(region.free[index].get());
    }
    region.free[index].set(offset + 1);
}
