//! DE: Der globale Allokator `SecretAlloc` und der Zustand des aktiven Bereichs je Thread.
//! EN: The global allocator `SecretAlloc` and the per-thread state of the active region.

use super::{imp, registry};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ptr;

pub(super) struct Active {
    pub(super) slot: usize,
    pub(super) base: usize,
    pub(super) len: usize,
    pub(super) used: Cell<usize>,
    pub(super) allocations: Cell<usize>,
    /// DE: Zuweisungen gehen ans System (siehe `outside`). EN: Allocations go to the system (see `outside`).
    pub(super) bypass: Cell<bool>,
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

/// DE: Globaler Allokator: im Bereich des Threads aus dem gesperrten Bereich, sonst aus dem System. Nur per
/// `#[global_allocator] static A: SecretAlloc = SecretAlloc;` in einem Programm oder Test setzen.
/// EN: Global allocator: from the locked region while the thread has one, otherwise from the system. Install only via
/// `#[global_allocator] static A: SecretAlloc = SecretAlloc;` in a program or test.
pub struct SecretAlloc;

fn in_region(address: *mut u8) -> Option<usize> {
    if registry::any() {
        registry::lookup(address as usize)
    } else {
        None
    }
}

// SAFETY: Zuweisungen im Bereich sind ausgerichtet, überlappen nicht und bleiben bis zum Ende des Aufrufs gültig
// (Freigabe im Bereich ist ein Zähler, Speicher wird erst nach `live == 0` überschrieben); alles andere geht an `System`.
unsafe impl GlobalAlloc for SecretAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let current = active();
        if current.is_null() {
            // SAFETY: Vorbedingungen von `GlobalAlloc::alloc` gelten unverändert.
            return unsafe { System.alloc(layout) };
        }
        // SAFETY: `ACTIVE` zeigt nur während `run` auf ein lebendes `Active` dieses Threads.
        let region = unsafe { &*current };
        if region.bypass.get() {
            // SAFETY: Vorbedingungen von `GlobalAlloc::alloc` gelten unverändert.
            return unsafe { System.alloc(layout) };
        }
        let start = region
            .used
            .get()
            .checked_add(layout.align() - 1)
            .map(|v| v & !(layout.align() - 1));
        let end = start.and_then(|s| s.checked_add(layout.size()));
        match (start, end) {
            // DE: Der Bereich ist seitenausgerichtet; größere Ausrichtung wird abgelehnt. EN: Region is page aligned.
            (Some(start), Some(end)) if end <= region.len && layout.align() <= imp::MIN_PAGE => {
                region.used.set(end);
                region.allocations.set(region.allocations.get() + 1);
                registry::count_alloc(region.slot);
                (region.base + start) as *mut u8
            }
            _ => ptr::null_mut(),
        }
    }

    unsafe fn dealloc(&self, address: *mut u8, layout: Layout) {
        if let Some(slot) = in_region(address) {
            registry::count_free(slot);
            return;
        }
        // SAFETY: Zeiger und Layout stammen nach der Vorbedingung von `alloc`, und nicht aus dem Bereich.
        unsafe { System.dealloc(address, layout) };
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let current = active();
        // SAFETY: `ACTIVE` zeigt nur während `run` auf ein lebendes `Active` dieses Threads.
        if current.is_null() || unsafe { (*current).bypass.get() } {
            // SAFETY: Vorbedingungen von `GlobalAlloc::alloc_zeroed` gelten unverändert.
            return unsafe { System.alloc_zeroed(layout) };
        }
        // SAFETY: Vorbedingungen gelten unverändert; der Bereich ist ohnehin genullt, das Nullen bleibt zur Sicherheit.
        let block = unsafe { self.alloc(layout) };
        if !block.is_null() {
            // SAFETY: `block` ist eben für `layout.size()` Bytes zugewiesen.
            unsafe { ptr::write_bytes(block, 0, layout.size()) };
        }
        block
    }

    unsafe fn realloc(&self, address: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let owner = in_region(address);
        let current = active();
        if current.is_null() && owner.is_none() {
            // SAFETY: Vorbedingungen von `GlobalAlloc::realloc` gelten unverändert; der Block gehört dem System.
            return unsafe { System.realloc(address, layout, new_size) };
        }
        // DE: Ein Bereichsblock wird nur vom Thread vergrößert, dem sein Bereich gehört; sonst würde er in den normalen
        //     Heap kopiert. Null lässt den alten Block gültig (infallible Zuweisung bricht ab).
        // EN: A region block is grown only by the thread that owns its region; otherwise it would be copied into the
        //     normal heap. Null keeps the old block valid (an infallible allocation aborts).
        let mine = if current.is_null() {
            None
        } else {
            // SAFETY: `ACTIVE` zeigt nur während `run` auf ein lebendes `Active` dieses Threads.
            let region = unsafe { &*current };
            (!region.bypass.get()).then_some(region.slot)
        };
        if owner.is_some_and(|slot| mine != Some(slot)) {
            return ptr::null_mut();
        }
        // SAFETY: Die Vorbedingung garantiert, dass `new_size` mit der Ausrichtung ein gültiges Layout ergibt.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        // SAFETY: Vorbedingungen von `alloc` gelten für das neue Layout.
        let new_block = unsafe { self.alloc(new_layout) };
        if !new_block.is_null() {
            // SAFETY: Beide Blöcke sind gültig und getrennt; kopiert wird höchstens die kleinere Größe.
            unsafe {
                ptr::copy_nonoverlapping(address, new_block, layout.size().min(new_size));
                self.dealloc(address, layout);
            }
        }
        new_block
    }
}
