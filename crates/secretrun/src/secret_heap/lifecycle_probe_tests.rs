//! Bounded, allocation-free observations through the live backing Arena owner (#612).

use super::imp::Arena;
use std::cell::Cell;

const MAX_EVENTS: usize = 128;
const MAX_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Default, Debug)]
pub(super) struct Counts {
    pub maps: usize,
    pub frees: usize,
    pub links: usize,
    pub releases: usize,
    pub bytes: usize,
    pub dirty: usize,
    pub bad_links: usize,
    pub final_dirty: usize,
    pub watched_frees: usize,
    pub watched_links: usize,
    pub invalid: bool,
}

#[derive(Clone, Copy)]
struct State {
    enabled: bool,
    base: *mut u8,
    len: usize,
    watched: usize,
    watched_len: usize,
    counts: Counts,
}

impl State {
    const EMPTY: Self = Self {
        enabled: false,
        base: std::ptr::null_mut(),
        len: 0,
        watched: 0,
        watched_len: 0,
        counts: Counts {
            maps: 0,
            frees: 0,
            links: 0,
            releases: 0,
            bytes: 0,
            dirty: 0,
            bad_links: 0,
            final_dirty: 0,
            watched_frees: 0,
            watched_links: 0,
            invalid: false,
        },
    };

    fn range(&mut self, address: usize, len: usize) -> Option<*mut u8> {
        let offset = address.checked_sub(self.base.addr());
        match offset.and_then(|offset| offset.checked_add(len).map(|end| (offset, end))) {
            Some((offset, end)) if !self.base.is_null() && end <= self.len => {
                // SAFETY: The live Arena owns this whole range. This pointer derives from its base,
                // never from the application pointer that dealloc/realloc has retired.
                Some(unsafe { self.base.add(offset) })
            }
            _ => {
                self.counts.invalid = true;
                None
            }
        }
    }
}

thread_local! {
    static OBSERVER: Cell<State> = const { Cell::new(State::EMPTY) };
}

/// No callback allocates, panics, copies pattern buffers or logs memory contents.
fn update(f: impl FnOnce(&mut State)) {
    let _ = OBSERVER.try_with(|cell| {
        let mut state = cell.get();
        if state.enabled {
            f(&mut state);
            cell.set(state);
        }
    });
}

pub(super) struct Observation;

impl Observation {
    pub fn start() -> Self {
        OBSERVER.with(|cell| {
            assert!(!cell.get().enabled, "nested lifecycle observer");
            cell.set(State {
                enabled: true,
                ..State::EMPTY
            });
        });
        Self
    }

    pub fn finish(self) -> Counts {
        let state = OBSERVER.with(Cell::get);
        assert!(
            state.base.is_null(),
            "owner still mapped at observation end"
        );
        let counts = state.counts;
        drop(self);
        counts
    }
}

impl Drop for Observation {
    fn drop(&mut self) {
        OBSERVER.with(|cell| cell.set(State::EMPTY));
    }
}

pub(super) fn mapped(arena: &Arena, len: usize) {
    update(|state| {
        if !state.base.is_null() || state.counts.maps >= MAX_EVENTS || len > MAX_BYTES {
            state.counts.invalid = true;
            return;
        }
        // The scope calls unmapped before dropping this Arena, including its caught-unwind path.
        state.base = arena.base();
        state.len = len;
        state.counts.maps += 1;
    });
}

pub(super) fn before_link(address: usize, len: usize) {
    update(|state| {
        // The allocator installation probe runs before the Arena observation is armed.
        if state.base.is_null() {
            return;
        }
        if state.counts.frees >= MAX_EVENTS || len > MAX_BYTES {
            state.counts.invalid = true;
            return;
        }
        let Some(base) = state.range(address, len) else {
            return;
        };
        state.counts.frees += 1;
        state.counts.bytes += len;
        if address == state.watched && len == state.watched_len {
            state.counts.watched_frees += 1;
        }
        for at in 0..len {
            // SAFETY: No allocation borrower is alive here; the owning thread has just wiped
            // this checked backing-Arena range, and has not inserted the free-list link yet.
            state.counts.dirty += usize::from(unsafe { base.add(at).read_volatile() } != 0);
        }
    });
}

pub(super) fn after_link(address: usize, len: usize, next: usize) {
    update(|state| {
        if state.base.is_null() {
            return;
        }
        if state.counts.links >= MAX_EVENTS || len < size_of::<usize>() || len > MAX_BYTES {
            state.counts.invalid = true;
            return;
        }
        let Some(base) = state.range(address, len) else {
            return;
        };
        state.counts.links += 1;
        if address == state.watched && len == state.watched_len {
            state.counts.watched_links += 1;
        }
        let metadata = next.to_ne_bytes();
        for at in 0..len {
            let expected = metadata.get(at).copied().unwrap_or(0);
            // SAFETY: Same exclusive backing-owner range as before_link; only the known metadata
            // word has been written since. Expected bytes are public offsets, not pattern copies.
            state.counts.bad_links +=
                usize::from(unsafe { base.add(at).read_volatile() } != expected);
        }
    });
}

pub(super) fn released(used: usize) {
    update(|state| {
        let Some(base) = state.range(state.base.addr(), used) else {
            return;
        };
        state.counts.releases += 1;
        for at in 0..used {
            // SAFETY: release checked live == 0 and completed its whole-region wipe. Arena remains
            // mapped until unmapped clears our raw owner pointer; no slice/reference is retained.
            state.counts.final_dirty += usize::from(unsafe { base.add(at).read_volatile() } != 0);
        }
    });
}

/// Identifies one fixture allocation in this mapping generation, without retaining its pointer.
pub(super) fn watch(address: usize, len: usize) {
    update(|state| {
        if state.watched != 0 || state.range(address, len).is_none() {
            state.counts.invalid = true;
            return;
        }
        state.watched = address;
        state.watched_len = len;
    });
}

pub(super) fn unmapped() {
    update(|state| {
        if state.base.is_null() {
            state.counts.invalid = true;
        }
        state.base = std::ptr::null_mut();
        state.len = 0;
        state.watched = 0;
        state.watched_len = 0;
    });
}
