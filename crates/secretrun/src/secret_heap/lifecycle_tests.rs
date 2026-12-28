//! Lifecycle observations run alone with synthetic bytes; no retired application pointer is read (#612).
#![allow(clippy::unwrap_used, clippy::panic)]

use super::lifecycle_probe_tests::{self as probe, Counts, Observation};
use super::{Public, imp, reuse, scope, tests};
use crate::locked_memory::isolated_test;
use std::alloc::{Layout, alloc, dealloc, realloc};
use std::hint::black_box;
use std::io::Read;

const CHILD: &str = "SECRETRUN_LIFECYCLE_CHILD";
const KIB: usize = 64;

/// Only inverted bytes exist outside the locked fixture; every generated plain byte is nonzero.
fn inverted() -> [u8; 16] {
    let mut needle = [0; 16];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut needle)
        .unwrap();
    needle.map(|byte| byte & 0x7f)
}

struct Block {
    address: *mut u8,
    layout: Layout,
}

// SAFETY: Block exclusively owns its allocation, like a Vec<u8>. Moving ownership permits the
// receiving thread to release it; production registry accounting keeps the backing Arena alive.
unsafe impl Send for Block {}

impl Block {
    fn new(size: usize, align: usize) -> Option<Self> {
        let layout = Layout::from_size_align(size, align).unwrap();
        assert!(size != 0);
        // SAFETY: Layout is valid and nonempty. This Block exclusively owns any returned allocation.
        let address = unsafe { alloc(layout) };
        (!address.is_null()).then_some(Self { address, layout })
    }

    fn fill(&mut self, needle: &[u8; 16]) {
        for at in 0..self.layout.size() {
            // SAFETY: Block is live, exclusively borrowed and bounded by its original allocation layout.
            unsafe { self.address.add(at).write_volatile(!needle[at % 16]) };
        }
        black_box(self);
    }

    fn matches(&self, len: usize, needle: &[u8; 16]) -> bool {
        assert!(len <= self.layout.size());
        (0..len).all(|at| {
            // SAFETY: Only a still-live application allocation is read here; retirement observations
            // instead derive their pointer from the independent live Arena owner in probe.
            unsafe { self.address.add(at).read_volatile() == !needle[at % 16] }
        })
    }

    fn zero(&self) -> bool {
        (0..self.layout.size()).all(|at| {
            // SAFETY: As above, within the live allocation; no dangling pointer from a prior owner.
            unsafe { self.address.add(at).read_volatile() == 0 }
        })
    }

    fn resize(&mut self, size: usize) -> bool {
        assert!(size != 0);
        let new_layout = Layout::from_size_align(size, self.layout.align()).unwrap();
        // SAFETY: Block owns address under layout, and new_layout validates the requested size.
        let address = unsafe { realloc(self.address, self.layout, size) };
        if address.is_null() {
            return false;
        }
        self.address = address;
        self.layout = new_layout;
        true
    }
}

impl Drop for Block {
    fn drop(&mut self) {
        // SAFETY: The pointer has the original/current layout, exactly one Block owns it, and it
        // is not inspected through this pointer again after dealloc returns.
        unsafe { dealloc(self.address, self.layout) };
    }
}

fn clean(counts: Counts, frees: usize, bytes: usize) {
    assert!(!counts.invalid, "invalid lifecycle measurement");
    assert_eq!(
        (counts.maps, counts.releases),
        (1, 1),
        "missing mapping/release observation"
    );
    assert_eq!(
        (counts.frees, counts.links, counts.bytes),
        (frees, frees, bytes),
        "missing free observation"
    );
    assert_eq!(
        counts.dirty, 0,
        "residue before free-list metadata insertion"
    );
    assert_eq!(
        counts.bad_links, 0,
        "residue beyond expected free-list metadata"
    );
    assert_eq!(counts.final_dirty, 0, "residue before Arena unmap");
}

fn child() {
    assert_eq!(
        std::env::var(CHILD).unwrap(),
        "1",
        "isolated child required"
    );
}

#[test]
fn lifecycle_observer_has_independent_dirty_and_bounds_controls() {
    isolated_test("secret_heap::lifecycle_tests::controls_child", CHILD);
}

#[test]
#[ignore = "execute only in an isolated child"]
fn controls_child() {
    child();
    let needle = inverted();
    let arena = imp::Arena::new(KIB * 1024, false).unwrap();
    let observation = Observation::start();
    probe::mapped(&arena, KIB * 1024);
    // SAFETY: Separate positive-control fixture owns its live Arena. No borrower exists, and both
    // writes are in bounds; all runtime-generated plain bytes stay in this locked control only.
    unsafe {
        arena.base().write_volatile(!needle[0]);
        arena.base().add(63).write_volatile(!needle[15]);
    }
    probe::before_link(arena.base().addr(), 64);
    probe::after_link(arena.base().addr(), 64, 0);
    probe::released(64);
    // SAFETY: Wipe the entire initialized, owned and page-aligned control mapping before release.
    unsafe { crate::secret_stack::wipe(arena.base(), KIB * 1024) };
    probe::unmapped();
    drop(arena);
    let counts = observation.finish();
    assert_eq!(
        (counts.dirty, counts.bad_links, counts.final_dirty),
        (2, 2, 2)
    );
    assert_eq!((counts.frees, counts.links, counts.bytes), (1, 1, 64));
    assert_eq!((counts.maps, counts.releases), (1, 1));
    assert!(!counts.invalid);

    let arena = imp::Arena::new(KIB * 1024, false).unwrap();
    let observation = Observation::start();
    probe::mapped(&arena, KIB * 1024);
    probe::before_link(arena.base().addr() + KIB * 1024 - 1, 2);
    probe::released(KIB * 1024 + 1);
    probe::unmapped();
    drop(arena);
    let counts = observation.finish();
    assert!(
        counts.invalid,
        "bounds errors must not become a clean measurement"
    );
    assert_eq!((counts.frees, counts.releases), (0, 0));
}

fn layout_case(size: usize, align: usize) {
    let needle = inverted();
    let observation = Observation::start();
    let ok = scope(4096, false, || {
        let Some(mut first) = Block::new(size, align) else {
            return false;
        };
        let Some(mut second) = Block::new(size, align) else {
            return false;
        };
        let valid = first.zero()
            && second.zero()
            && first.address.addr().is_multiple_of(align)
            && second.address.addr().is_multiple_of(align);
        first.fill(&needle);
        second.fill(&needle);
        let valid = valid && first.matches(size, &needle) && second.matches(size, &needle);
        let address = second.address.addr();
        drop(first);
        drop(second);
        let Some(third) = Block::new(size, align) else {
            return false;
        };
        let class = reuse::class(third.layout);
        let valid = valid
            && third.zero()
            && third.address.addr().is_multiple_of(align)
            && (class.is_none() || third.address.addr() == address);
        drop(third);
        valid
    })
    .unwrap()
    .0;
    assert!(ok, "live block contents, alignment or reuse control failed");
    let counts = observation.finish();
    match reuse::class(Layout::from_size_align(size, align).unwrap()) {
        Some((_, class)) => clean(counts, 3, 3 * class),
        None => clean(counts, 0, 0), // Non-class blocks are intentionally wiped only at scope exit.
    }
}

#[test]
fn lifecycle_class_padding_alignment_and_nonclass_blocks() {
    isolated_test("secret_heap::lifecycle_tests::layouts_child", CHILD);
}

#[test]
#[ignore = "execute only in an isolated child"]
fn layouts_child() {
    child();
    for size in [
        1,
        15,
        16,
        17,
        63,
        64,
        65,
        4095,
        4096,
        4097,
        (1 << 20) - 1,
        1 << 20,
        (1 << 20) + 1,
    ] {
        layout_case(size, 8);
    }
    for align in [1, 16, 64] {
        layout_case(65, align);
    }
}

#[test]
fn lifecycle_realloc_growth_shrink_and_failure_preserve_live_ownership() {
    isolated_test("secret_heap::lifecycle_tests::realloc_child", CHILD);
}

#[test]
#[ignore = "execute only in an isolated child"]
fn realloc_child() {
    child();
    let needle = inverted();
    let observation = Observation::start();
    let ok = scope(KIB, false, || {
        let Some(mut block) = Block::new(64, 8) else {
            return false;
        };
        block.fill(&needle);
        let original = block.address.addr();
        if !block.resize(128) {
            return false;
        }
        let moved = block.address.addr() != original && block.matches(64, &needle);
        block.fill(&needle);
        if !block.resize(16) {
            return false;
        }
        let valid = moved && block.matches(16, &needle);
        let before = block.address.addr();
        let refused = !block.resize(2 * KIB * 1024);
        valid && refused && block.address.addr() == before && block.matches(16, &needle)
    })
    .unwrap()
    .0;
    assert!(ok, "realloc move/shrink/failure ownership control failed");
    clean(observation.finish(), 3, 64 + 128 + 16);
}

fn returns_error(needle: &[u8; 16]) -> Result<(), ()> {
    let mut block = Block::new(64, 8).ok_or(())?;
    block.fill(needle);
    if !block.matches(64, needle) {
        return Ok(());
    }
    Err(())
}

#[test]
fn lifecycle_returned_error_and_unwind_are_observed_before_unmap() {
    isolated_test("secret_heap::lifecycle_tests::exits_child", CHILD);
}

#[test]
#[ignore = "execute only in an isolated child"]
fn exits_child() {
    child();
    let needle = inverted();
    let observation = Observation::start();
    assert!(
        scope(KIB, false, || returns_error(&needle).is_err())
            .unwrap()
            .0
    );
    clean(observation.finish(), 1, 64);

    let observation = Observation::start();
    let caught = tests::silenced(|| {
        std::panic::catch_unwind(|| {
            let _ = scope(KIB, false, || -> Public<u8> {
                let mut block = Block::new(64, 8).unwrap();
                block.fill(&needle);
                if !block.matches(64, &needle) {
                    return Public(1);
                }
                probe::watch(block.address.addr(), 64);
                black_box(&block);
                panic!("synthetic lifecycle unwind");
            });
        })
    });
    assert!(caught.is_err(), "unwind positive control was not reached");
    let counts = observation.finish();
    // The Rust panic runtime may make additional allocations; the fixture's 64-byte free must
    // be present, and every observed runtime free must also be checked without assuming its count.
    assert!(counts.frees >= 1 && counts.bytes >= 64);
    assert_eq!(
        (counts.watched_frees, counts.watched_links),
        (1, 1),
        "fixture free was not observed"
    );
    clean(counts, counts.frees, counts.bytes);
}

#[test]
fn lifecycle_foreign_free_waits_for_the_owning_scope_wipe() {
    isolated_test("secret_heap::lifecycle_tests::foreign_child", CHILD);
}

#[test]
#[ignore = "execute only in an isolated child"]
fn foreign_child() {
    child();
    let needle = inverted();
    let observation = Observation::start();
    let ok = scope(KIB, false, || {
        let Some(mut block) = Block::new(64, 8) else {
            return false;
        };
        block.fill(&needle);
        if !block.matches(64, &needle) {
            return false;
        }
        probe::watch(block.address.addr(), 64);
        // Join establishes quiescence before the owner can inspect/wipe the backing region.
        std::thread::spawn(move || drop(block)).join().is_ok()
    })
    .unwrap()
    .0;
    assert!(ok, "foreign-free handoff failed");
    let counts = observation.finish();
    assert_eq!(
        (counts.watched_frees, counts.watched_links),
        (0, 0),
        "foreign free must not use the owner's free list"
    );
    clean(counts, counts.frees, counts.bytes);
}
