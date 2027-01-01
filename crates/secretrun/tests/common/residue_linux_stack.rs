//! Searches the stack of the calling thread.

use super::linux_read::readable_regions;
use super::{by_first_byte, matches};

/// Searches the calling thread's stack (also below the stack pointer). Bounds and buffer are set up early so the
/// search itself barely uses the stack.
pub struct StackProbe {
    start: u64,
    end: u64,
    mem: std::fs::File,
    buf: Vec<u8>,
}

impl StackProbe {
    pub fn assert_covers(&self, bytes: &[u8]) {
        let start = bytes.as_ptr() as usize as u64;
        let end = start.checked_add(bytes.len() as u64).unwrap();
        assert!(
            self.start <= start && end <= self.end,
            "live control outside own stack bounds"
        );
    }

    pub fn new() -> Self {
        let (start, end) = own_stack();
        Self {
            start,
            end,
            mem: std::fs::File::open("/proc/self/mem").unwrap(),
            buf: vec![0u8; 1 << 20],
        }
    }

    pub fn count(&mut self, inverted: &[u8]) -> usize {
        self.count_each(&[inverted.to_vec()])[0]
    }

    /// Hits per pattern. All are counted in one pass, because every pass can overwrite what a call left behind.
    pub fn count_each(&mut self, needles: &[Vec<u8>]) -> Vec<usize> {
        use std::os::unix::fs::FileExt;
        let width = needles.iter().map(Vec::len).max().expect("a pattern");
        assert!(needles.iter().all(|n| !n.is_empty()) && width <= self.buf.len());
        let by_first_byte = by_first_byte(needles);
        let mut found = vec![0; needles.len()];
        let mapped = stack_mappings(self.start, self.end);
        assert!(!mapped.is_empty(), "no readable own stack mapping");
        for (start, end) in mapped {
            let mut at = start;
            while at < end {
                let n = ((end - at) as usize).min(self.buf.len());
                // An incomplete measurement is an error, never a zero match.
                self.mem
                    .read_exact_at(&mut self.buf[..n], at)
                    .expect("read actual own stack mapping");
                let last = at + n as u64 >= end;
                // The next chunk repeats the last bytes; matches starting there are counted then.
                let starts = if last { n } else { n - (width - 1) };
                for at in 0..starts {
                    for &index in &by_first_byte[usize::from(self.buf[at])] {
                        let window = self.buf[..n].get(at..at + needles[index].len());
                        found[index] +=
                            usize::from(window.is_some_and(|w| matches(w, &needles[index])));
                    }
                }
                zeroize::Zeroize::zeroize(&mut self.buf[..n]);
                if last {
                    break;
                }
                at += starts as u64;
            }
        }
        found
    }
}

/// Spawned threads get at least this much stack; less means the mapping is split and the search would miss a part.
pub(super) const THREAD_STACK: u64 = 2 << 20;

/// More than glibc puts above the first frame of a thread: thread-local variables and its own thread data.
const THREAD_DATA: u64 = 64 << 10;

thread_local! {
    static ABOVE_ALL_FRAMES: u8 = const { 0 };
}

/// Bounds of the calling thread's stack: from the guard page up to the thread-local variables, which glibc puts above
/// the first frame. The end of the mapping is no bound, the kernel can merge it with a neighbour. The main thread's
/// stack still grows, so its range reaches down to the next mapping.
pub(super) fn own_stack() -> (u64, u64) {
    let marker = 0u8;
    let here = std::hint::black_box(&raw const marker) as usize as u64;
    let regions = readable_regions().0;
    let own = regions
        .iter()
        .position(|r| r.start <= here && here < r.end)
        .expect("own stack mapping");
    let region = &regions[own];
    if region.name == "[stack]" {
        return (own.checked_sub(1).map_or(0, |i| regions[i].end), region.end);
    }
    let end = ABOVE_ALL_FRAMES.with(|above| std::ptr::from_ref(above).addr() as u64);
    assert!(
        here < end && end <= region.end,
        "thread data not above the stack"
    );
    assert!(
        end - region.start >= THREAD_STACK - THREAD_DATA,
        "split stack mapping"
    );
    (region.start, end)
}

// Current readable stack parts only; merge adjacent VMAs so patterns spanning
// a lock/VMA boundary are not lost. Never include a neighboring heap allocation.
fn stack_mappings(low: u64, high: u64) -> Vec<(u64, u64)> {
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for region in readable_regions().0 {
        let start = region.start.max(low);
        let end = region.end.min(high);
        if start >= end {
            continue;
        }
        if let Some(last) = ranges.last_mut()
            && last.1 == start
        {
            last.1 = end;
        } else {
            ranges.push((start, end));
        }
    }
    ranges
}
