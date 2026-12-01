//! DE: Register aller Bereiche des Prozesses, damit `dealloc` Zeiger aus jedem Thread erkennt und je Bereich mitzählt,
//! was noch lebt. EN: Registry of all regions of the process, so `dealloc` recognises pointers from any thread and
//! counts per region what is still alive.

use std::sync::atomic::{AtomicUsize, Ordering};

const SLOTS: usize = 64;

struct Slot {
    base: AtomicUsize,
    len: AtomicUsize,
    live: AtomicUsize,
}

static REGISTRY: [Slot; SLOTS] = [const {
    Slot {
        base: AtomicUsize::new(0),
        len: AtomicUsize::new(0),
        live: AtomicUsize::new(0),
    }
}; SLOTS];
static REGIONS: AtomicUsize = AtomicUsize::new(0);

/// DE: Trägt einen Bereich ein; `None`, wenn alle Plätze belegt sind. EN: Registers a region; `None` if all slots are taken.
pub(super) fn register(base: usize, len: usize) -> Option<usize> {
    for (i, slot) in REGISTRY.iter().enumerate() {
        if slot
            .len
            .compare_exchange(0, len, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            slot.live.store(0, Ordering::Relaxed);
            slot.base.store(base, Ordering::Release);
            REGIONS.fetch_add(1, Ordering::Release);
            return Some(i);
        }
    }
    None
}

pub(super) fn unregister(index: usize) {
    let slot = &REGISTRY[index];
    slot.base.store(0, Ordering::Release);
    slot.len.store(0, Ordering::Release);
    REGIONS.fetch_sub(1, Ordering::Release);
}

/// DE: Gibt es überhaupt einen Bereich? Schneller Pfad für `dealloc`. EN: Is there any region? Fast path for `dealloc`.
pub(super) fn any() -> bool {
    REGIONS.load(Ordering::Acquire) != 0
}

/// DE: Platz des Bereichs, der `address` enthält. Anfang wird nach der Länge erneut gelesen, damit kein Paar aus zwei
/// Belegungen desselben Platzes entsteht. EN: Slot of the region containing `address`. The base is re-read after the
/// length so that no pair from two occupations of the same slot arises.
pub(super) fn lookup(address: usize) -> Option<usize> {
    REGISTRY.iter().position(|slot| {
        let base = slot.base.load(Ordering::Acquire);
        if base == 0 {
            return false;
        }
        let len = slot.len.load(Ordering::Acquire);
        base == slot.base.load(Ordering::Acquire) && address.wrapping_sub(base) < len
    })
}

pub(super) fn count_alloc(slot: usize) {
    REGISTRY[slot].live.fetch_add(1, Ordering::Relaxed);
}

/// DE: Freigabe veröffentlichen, damit der Wipe sie sieht. EN: Publish the release so that the wipe sees it.
pub(super) fn count_free(slot: usize) {
    REGISTRY[slot].live.fetch_sub(1, Ordering::Release);
}

pub(super) fn live(slot: usize) -> usize {
    REGISTRY[slot].live.load(Ordering::Acquire)
}
