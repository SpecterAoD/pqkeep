//! Random allocator calls in the region (#633). `Probe` shows that it is wiped afterwards; the broken allocators show that
//! the checks find something. The fuzz target `hardened_run` uses the same sequences.

// Tests may use unwrap/expect.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../tests/common/random_blocks.rs"]
mod random_blocks;

#[cfg(target_os = "linux")]
use super::Public;
use super::tests::{scope_probed, silenced};
use super::{SecretAlloc, active};
use random_blocks::{Done, Random, Region, STEP, sequence};
use std::alloc::{GlobalAlloc, Layout};
use std::cell::Cell;
use std::ptr;

/// Uses the region of the thread, like the installed one.
static REGION: SecretAlloc = SecretAlloc::system();

/// The bounds of the region that is active on this thread.
fn active_region() -> Region {
    // SAFETY: Null outside a scope, otherwise valid until the scope ends, which is after this call.
    let active = unsafe { active().as_ref() }.expect("inside a scope");
    Region {
        start: Some(active.base),
        size: active.len,
    }
}

const REGIONS_KIB: [usize; 4] = [64, 100, 512, 4096];

#[test]
fn random_sequences_keep_their_blocks_and_leave_a_wiped_region() {
    let mut total = Done::default();
    for (seed, kib) in (1..=48).zip(REGIONS_KIB.into_iter().cycle()) {
        let input = Random(seed).bytes(200 * STEP);
        // Page-rounded, as the region is.
        let region = (kib * 1024).next_multiple_of(super::page_size().unwrap());
        let mut found = Err("not executed");
        let ((), probe) = scope_probed(kib, || {
            found = sequence(&REGION, active_region(), 0, &input);
        })
        .expect("scope (RLIMIT_MEMLOCK?)");
        let done = found.unwrap_or_else(|error| unreachable!("seed {seed}: {error}"));
        assert!(probe.clean, "seed {seed}: not wiped");
        assert!(done.peak <= probe.high_water, "seed {seed}: {done:?}");
        assert!(probe.high_water <= region, "seed {seed}: {probe:?}");
        assert_eq!(probe.allocations, done.blocks + done.grown, "seed {seed}");
        total.refused += done.refused;
        total.grown += done.grown;
    }
    assert!(total.refused > 100 && total.grown > 500, "{total:?}");
}

/// A panic in the middle drops everything, and the next call on the thread starts with an empty region.
#[test]
fn a_panic_after_random_steps_leaves_the_thread_usable() {
    silenced(|| {
        for seed in 1..=100 {
            let mut random = Random(seed);
            let mut below = |limit| usize::try_from(random.next() % limit).unwrap();
            let count = 1 + below(40);
            let sizes: Vec<_> = (0..count).map(|_| below(1500)).collect();
            let caught = std::panic::catch_unwind(|| {
                scope_probed(256, || {
                    let mut blocks = Vec::new();
                    for size in &sizes {
                        blocks.push(vec![0xa5u8; *size]);
                    }
                    assert!(blocks.is_empty(), "always");
                })
            });
            assert!(caught.is_err(), "seed {seed}: no panic");
            let ((), probe) = scope_probed(64, || ()).unwrap();
            assert_eq!((probe.allocations, probe.high_water), (0, 0), "seed {seed}");
        }
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    Overlap,
    Misaligned,
    Dirty,
    LosesContent,
    RefusesEarly,
    WritesOnRefusal,
    Outside,
    /// Every block, so that their distance looks right.
    AllOutside,
}

const ARENA: usize = 1 << 20;

/// Hands out memory from the front and never takes it back, with one fault.
struct Broken {
    fault: Fault,
    /// Twice as large as the region it pretends to be.
    memory: Vec<Cell<u8>>,
    used: Cell<usize>,
    count: Cell<usize>,
}

impl Broken {
    fn new(fault: Fault) -> Self {
        Self {
            fault,
            memory: vec![Cell::new(0); 2 * ARENA + 4096],
            used: Cell::new(0),
            count: Cell::new(0),
        }
    }

    fn region(&self) -> Region {
        Region {
            start: Some(self.memory.as_ptr().addr().next_multiple_of(4096)),
            size: ARENA,
        }
    }

    /// The fault shows up now and then only.
    fn faulty(&self, fault: Fault) -> bool {
        self.fault == fault && self.count.get() % 5 == 4
    }
}

// SAFETY: Hands out separate, aligned memory without a fault. With one it breaks this promise on purpose, but stays inside
// `memory`; `sequence` accesses the blocks only through raw pointers.
unsafe impl GlobalAlloc for Broken {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.count.set(self.count.get() + 1);
        let base = self.memory.as_ptr().addr();
        let first = self.region().start.unwrap_or(base) - base;
        let mut start = self.used.get().next_multiple_of(layout.align());
        if self.faulty(Fault::Overlap) {
            start = start.saturating_sub(layout.align());
        }
        let end = start + layout.size();
        if end > ARENA || self.faulty(Fault::RefusesEarly) {
            return ptr::null_mut();
        }
        self.used.set(end);
        let mut start = first + start;
        if self.faulty(Fault::Misaligned) && layout.align() > 1 {
            start += 1;
            self.used.set(end + 1);
        }
        if self.faulty(Fault::Outside) || self.fault == Fault::AllOutside {
            start += ARENA;
        }
        if self.faulty(Fault::Dirty) {
            self.memory[start + layout.size() - 1].set(0xa5);
        }
        self.memory[start].as_ptr()
    }

    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}

    unsafe fn realloc(&self, address: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let copied = layout.size().min(size);
        // SAFETY: Non-zero size and an alignment from a valid layout.
        let new = unsafe { self.alloc(Layout::from_size_align_unchecked(size, layout.align())) };
        if new.is_null() {
            if self.fault == Fault::WritesOnRefusal {
                // SAFETY: The old block is alive and not empty.
                unsafe { address.write(0) };
            }
            return new;
        }
        let copied = copied - usize::from(self.faulty(Fault::LosesContent));
        // SAFETY: Both lie in `memory`; `copy` also permits overlapping.
        unsafe { ptr::copy(address, new, copied) };
        new
    }
}

/// How the first of 60 sequences that finds something ends, with or without the address of the region.
fn first_error(fault: Fault, known: bool) -> Option<&'static str> {
    (1..=60).find_map(|seed| {
        let input = Random(seed).bytes(40 * STEP);
        let broken = Broken::new(fault);
        let mut region = broken.region();
        region.start = region.start.filter(|_| known);
        sequence(&broken, region, 0, &input).err()
    })
}

#[test]
fn every_broken_allocator_is_found_and_the_right_one_is_not() {
    let expected = [
        (Fault::None, None),
        (Fault::Overlap, Some("blocks overlap")),
        (Fault::Misaligned, Some("not aligned")),
        (Fault::Dirty, Some("not wiped")),
        (Fault::LosesContent, Some("content lost")),
        (Fault::RefusesEarly, Some("refused although there is room")),
        (Fault::WritesOnRefusal, Some("refused growth changed it")),
        (Fault::Outside, Some("outside the region")),
        (Fault::AllOutside, Some("outside the region")),
    ];
    for (fault, error) in expected {
        assert_eq!(first_error(fault, true), error, "{fault:?}");
        // Without the address, blocks that all lie outside look right: hence the comparison with the measured use.
        let error = error.filter(|_| fault != Fault::AllOutside);
        assert_eq!(first_error(fault, false), error, "{fault:?}, no address");
    }
}

/// `Public` keeps a result from inside `run` usable: the same sequences through the public interface.
#[cfg(target_os = "linux")]
#[test]
fn the_reported_demand_covers_the_blocks() {
    let input = Random(7).bytes(100 * STEP);
    let limits = crate::Limits::kib(64, 512);
    let (Public((ok, peak)), usage) =
        crate::measure(limits, Public(&input[..]), |Public(input)| {
            let done = sequence(&REGION, active_region(), 0, input);
            Public((done.is_ok(), done.map_or(0, |done| done.peak)))
        })
        .unwrap();
    assert!(
        ok && peak > 0 && peak <= usage.heap_bytes,
        "{peak} {usage:?}"
    );
}
