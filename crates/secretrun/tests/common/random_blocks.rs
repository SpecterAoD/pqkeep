//! Random allocator calls, checked after every step. Shared by the unit tests and the fuzz target `hardened_run`. Never
//! allocates for itself: inside `run` that would change the region under test.

// Not every program uses everything.
#![allow(dead_code)]

use std::alloc::{GlobalAlloc, Layout};
use std::ops::Range;

/// Blocks alive at the same time.
const SLOTS: usize = 24;
/// Bytes of input for one step.
pub const STEP: usize = 4;

/// The region that all blocks must lie in.
#[derive(Debug, Clone, Copy)]
pub struct Region {
    /// Its address. `None` if the caller cannot know it: then only the distance between the blocks is checked, and the
    /// caller must compare [`Done::peak`] with the measured use of the region.
    pub start: Option<usize>,
    pub size: usize,
}

/// What a sequence did; shows that the interesting cases were reached.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Done {
    pub blocks: usize,
    pub grown: usize,
    pub refused: usize,
    /// Most bytes alive at the same time.
    pub peak: usize,
}

struct Block {
    address: *mut u8,
    layout: Layout,
    mark: u8,
}

impl Block {
    fn range(&self) -> Range<usize> {
        let start = self.address.addr();
        start..start + self.layout.size()
    }

    /// Byte `i` of the content: differs between neighbours, between blocks and from zero.
    fn expected(mark: u8, i: usize) -> u8 {
        #[allow(clippy::cast_possible_truncation)]
        let position = (i ^ (i >> 8)) as u8;
        position.wrapping_mul(31).wrapping_add(mark) | 1
    }

    fn fill(&self) {
        for i in 0..self.layout.size() {
            // SAFETY: Inside the block, which belongs to this sequence.
            unsafe { self.address.add(i).write(Self::expected(self.mark, i)) };
        }
    }

    /// Do the first `len` bytes hold the content and all others zero?
    fn holds(&self, len: usize) -> bool {
        (0..self.layout.size()).all(|i| {
            let expected = if i < len {
                Self::expected(self.mark, i)
            } else {
                0
            };
            // SAFETY: Inside the block. The allocators under test hand out initialised memory.
            unsafe { self.address.add(i).read() == expected }
        })
    }
}

/// Size and alignment for two bytes of input: often around powers of two, up to 1.5 MiB and a page.
fn layout(size: u8, more: u8) -> Layout {
    let base = 1usize << (size % 21);
    let size = match size / 21 % 4 {
        0 => base,
        1 => base + 1,
        2 => (base - 1).max(1),
        _ => base + base / 2,
    };
    let align = 1usize << (more % 13);
    // `align` is a power of two and the sum far below `isize::MAX`.
    Layout::from_size_align(size, align).unwrap_or(Layout::new::<u64>())
}

/// The most that a request can take from the region.
fn cost(layout: Layout) -> usize {
    layout.size().next_power_of_two().max(16) + layout.align().max(16)
}

struct Sequence<'a, A> {
    allocator: &'a A,
    region: Region,
    blocks: [Option<Block>; SLOTS],
    /// Upper bound of what the sequence has taken from the region.
    taken: usize,
    alive: usize,
    done: Done,
}

impl<A: GlobalAlloc> Sequence<'_, A> {
    /// Checks a new block that shall hold the first `len` bytes of the content.
    fn check(&self, new: &Block, len: usize) -> Result<(), &'static str> {
        let range = new.range();
        if !range.start.is_multiple_of(new.layout.align()) {
            return Err("not aligned");
        }
        let (mut low, mut high) = (range.start, range.end);
        for other in self.blocks.iter().flatten().map(Block::range) {
            if range.start < other.end && other.start < range.end {
                return Err("blocks overlap");
            }
            (low, high) = (low.min(other.start), high.max(other.end));
        }
        let inside = match self.region.start {
            Some(start) => start <= low && high <= start + self.region.size,
            None => high - low <= self.region.size,
        };
        if !inside {
            return Err("outside the region");
        }
        if !new.holds(len) {
            return Err(if len == 0 {
                "not wiped"
            } else {
                "content lost"
            });
        }
        Ok(())
    }

    /// A refused request is right only if the region can be full.
    fn refused(&mut self, layout: Layout) -> Result<(), &'static str> {
        self.done.refused += 1;
        if self.taken + cost(layout) <= self.region.size {
            return Err("refused although there is room");
        }
        Ok(())
    }

    fn keep(&mut self, slot: usize, block: Block) {
        block.fill();
        self.taken += cost(block.layout);
        self.alive += block.layout.size();
        self.done.peak = self.done.peak.max(self.alive);
        self.blocks[slot] = Some(block);
    }

    fn create(&mut self, slot: usize, layout: Layout, zeroed: bool) -> Result<(), &'static str> {
        // SAFETY: The size is not zero.
        let address = unsafe {
            if zeroed {
                self.allocator.alloc_zeroed(layout)
            } else {
                self.allocator.alloc(layout)
            }
        };
        if address.is_null() {
            return self.refused(layout);
        }
        self.done.blocks += 1;
        #[allow(clippy::cast_possible_truncation)]
        let mark = self.done.blocks as u8;
        let block = Block {
            address,
            layout,
            mark,
        };
        let result = self.check(&block, 0);
        self.keep(slot, block);
        result
    }

    fn resize(&mut self, slot: usize, old: Block, size: usize) -> Result<(), &'static str> {
        let layout = Layout::from_size_align(size, old.layout.align()).unwrap_or(old.layout);
        // SAFETY: The block is alive with this layout; the new size is valid for its alignment and not zero.
        let address = unsafe {
            self.allocator
                .realloc(old.address, old.layout, layout.size())
        };
        if address.is_null() {
            let intact = old.holds(old.layout.size());
            self.blocks[slot] = Some(old);
            self.refused(layout)?;
            return intact.then_some(()).ok_or("refused growth changed it");
        }
        self.alive -= old.layout.size();
        self.done.grown += 1;
        let block = Block {
            address,
            layout,
            mark: old.mark,
        };
        let result = self.check(&block, old.layout.size().min(size));
        self.keep(slot, block);
        result
    }

    fn free(&mut self, block: &Block) -> Result<(), &'static str> {
        let intact = block.holds(block.layout.size());
        self.alive -= block.layout.size();
        // SAFETY: The block is alive with this layout and was taken out of `blocks`.
        unsafe { self.allocator.dealloc(block.address, block.layout) };
        intact.then_some(()).ok_or("changed by another block")
    }

    fn step(&mut self, step: [u8; STEP]) -> Result<(), &'static str> {
        let [what, slot, size, more] = step;
        let slot = usize::from(slot) % SLOTS;
        let layout = layout(size, more);
        match (self.blocks[slot].take(), what % 4) {
            (None, kind) => self.create(slot, layout, kind == 0),
            (Some(old), 0 | 1) => self.resize(slot, old, layout.size()),
            (Some(old), _) => self.free(&old),
        }
    }
}

/// Carries out the steps in `input` in `region`, of which the caller has already taken at most `used`,
/// and frees everything, also after an error.
///
/// # Errors
/// What the allocator did wrong.
pub fn sequence<A: GlobalAlloc>(
    allocator: &A,
    region: Region,
    used: usize,
    input: &[u8],
) -> Result<Done, &'static str> {
    let mut state = Sequence {
        allocator,
        region,
        blocks: [const { None }; SLOTS],
        taken: used,
        alive: 0,
        done: Done::default(),
    };
    let (steps, _) = input.as_chunks::<STEP>();
    let mut result = steps.iter().try_for_each(|step| state.step(*step));
    for slot in 0..SLOTS {
        if let Some(block) = state.blocks[slot].take() {
            result = result.and(state.free(&block));
        }
    }
    result.map(|()| state.done)
}

/// Reproducible bytes (xorshift64*).
pub struct Random(pub u64);

impl Random {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next().to_le_bytes()[7]).collect()
    }
}
