//! Searches for a 32-byte key and for parts of it: both halves, and every 8-byte window as a count of its own.

// Not every test program uses everything.
#![allow(dead_code)]

use std::hint::black_box;

const HALF: usize = 16;
const WINDOW: usize = 8;

/// Hits of the parts of a key.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KeyHits {
    /// First and second half.
    pub halves: [usize; 2],
    /// All 8-byte windows together. A copied half contains nine of them.
    pub windows: usize,
}

impl KeyHits {
    /// Which half was found, and whether any window was.
    pub fn seen(&self) -> [bool; 3] {
        [self.halves[0] > 0, self.halves[1] > 0, self.windows > 0]
    }
}

/// The inverted search patterns: the halves, then the windows at every offset.
pub fn key_needles(byte: fn(usize) -> u8) -> Vec<Vec<u8>> {
    let part = |from: usize, len| (from..from + len).map(|i| !byte(i)).collect();
    [part(0, HALF), part(HALF, HALF)]
        .into_iter()
        .chain((0..=2 * HALF - WINDOW).map(|from| part(from, WINDOW)))
        .collect()
}

/// `counts` holds the hits of each pattern of [`key_needles`].
pub fn key_hits(counts: &[usize]) -> KeyHits {
    KeyHits {
        halves: [counts[0], counts[1]],
        windows: counts[2..].iter().sum(),
    }
}

/// Calls `f` some frames deeper, so that the search does not overwrite what the call left on the stack.
pub fn deep<R>(levels: usize, f: impl FnOnce() -> R) -> R {
    let pad = black_box([0u8; 2048]);
    let result = if levels == 0 {
        f()
    } else {
        deep(levels - 1, f)
    };
    black_box(&pad);
    result
}

/// Runs `search` on a new thread whose stack holds nothing from earlier threads: glibc reuses the stacks of finished
/// threads without clearing them, so the key of another control could otherwise be counted here.
pub fn on_cleared_stack<R: Send + 'static>(search: impl FnOnce() -> R + Send + 'static) -> R {
    std::thread::spawn(|| {
        clear_below();
        call(search)
    })
    .join()
    .unwrap()
}

/// More than the controls use of their stack, less than a thread has.
const CLEARED: usize = 512 << 10;

#[expect(
    clippy::large_stack_arrays,
    reason = "the large frame is what overwrites the stack"
)]
#[inline(never)]
fn clear_below() {
    black_box(&mut [0u8; CLEARED]);
}

/// A frame of its own, so that everything `f` uses lies in the cleared part.
#[inline(never)]
fn call<R>(f: impl FnOnce() -> R) -> R {
    f()
}
