//! Residue search in the own process memory: counts hits of a pattern in locked pages, in all other pages and in
//! the stack of the calling thread. The pattern is only passed inverted so that it never appears in memory itself.
//! Read buffers are overwritten after each chunk.

// Test helper: unwrap deliberately allowed.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

/// Hits per category.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Hits {
    /// In locked pages (allowed).
    pub locked: usize,
    /// Outside locked pages (finding).
    pub open: usize,
    /// In the calling thread's stack (not judged).
    pub stack: usize,
    /// Where hits outside locked pages were found.
    pub places: Vec<String>,
    /// `memfd_secret` regions proven unreadable (#480; not scanned, sealed).
    pub sealed: usize,
}

/// Is `address` in a `memfd_secret` region?
pub fn sealed_contains(address: usize) -> bool {
    let maps = std::fs::read_to_string("/proc/self/maps").expect("read own maps");
    let address = address as u64;
    maps.lines()
        .filter(|l| l.split_whitespace().nth(5) == Some(SECRETMEM))
        .any(|l| {
            let range = l.split_whitespace().next().unwrap();
            let (s, e) = range.split_once('-').unwrap();
            (u64::from_str_radix(s, 16).unwrap()..u64::from_str_radix(e, 16).unwrap())
                .contains(&address)
        })
}

/// Name of `memfd_secret` mappings.
const SECRETMEM: &str = "/secretmem";

/// Inverts the bytes.
pub fn inverted(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| !b).collect()
}

fn matches(window: &[u8], inverted: &[u8]) -> bool {
    window.iter().zip(inverted).all(|(a, b)| !a == *b)
}

/// The patterns that start with each byte as it is in memory. So each position is compared with few of many patterns.
fn by_first_byte(needles: &[impl AsRef<[u8]>]) -> Vec<Vec<usize>> {
    let mut first = vec![Vec::new(); 256];
    for (index, needle) in needles.iter().enumerate() {
        first[usize::from(!needle.as_ref()[0])].push(index);
    }
    first
}

pub(crate) struct Region {
    name: String,
    start: u64,
    end: u64,
    locked_kb: u64,
}

/// Writable memory regions with their locked size from /proc/self/smaps.
fn regions() -> (Vec<Region>, String) {
    let text = linux_read::stable_smaps();
    let mut regions: Vec<Region> = Vec::new();
    let mut readable = false;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let first = parts.next().unwrap_or("");
        let perms = parts.next().unwrap_or("");
        if first.contains('-')
            && perms.len() == 4
            && first.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
        {
            let name = line
                .split_whitespace()
                .nth(5)
                .unwrap_or("[anon]")
                .to_string();
            let (s, e) = first.split_once('-').unwrap();
            readable =
                perms.starts_with("rw") && !name.starts_with("[vvar") && !name.starts_with("[vsys");
            if readable {
                regions.push(Region {
                    name,
                    start: u64::from_str_radix(s, 16).unwrap(),
                    end: u64::from_str_radix(e, 16).unwrap(),
                    locked_kb: 0,
                });
            }
        } else if readable && line.starts_with("Locked:") {
            regions.last_mut().unwrap().locked_kb =
                line.split_whitespace().nth(1).unwrap().parse().unwrap();
        }
    }
    // The smaps string is itself part of the snapshot and must live until after the scan.
    (regions, text)
}

#[path = "residue_guard.rs"]
mod guard;

#[path = "residue_linux_read.rs"]
mod linux_read;
/// Scans the process in one pass for all inverted patterns.
pub fn scan(needles: &[&[u8]]) -> Vec<Hits> {
    linux_read::scan(needles)
}

/// Injectable read seam; any missing byte invalidates the entire measurement.
struct Window<'a> {
    start: u64,
    regions: &'a [Region],
    here: u64,
}

fn classify_matches(
    all: &mut [Hits],
    needles: &[&[u8]],
    buf: &[u8],
    count_until: usize,
    window: &Window<'_>,
) {
    let by_first_byte = by_first_byte(needles);
    for at in 0..count_until.min(buf.len()) {
        for &index in &by_first_byte[usize::from(buf[at])] {
            let (hits, needle) = (&mut all[index], needles[index]);
            let candidate = buf.get(at..at + needle.len());
            if !candidate.is_some_and(|found| matches(found, needle)) {
                continue;
            }
            let start = window.start + at as u64;
            let end = start + needle.len() as u64;
            // Regions are sorted by address: find the first covered one, then walk only up to `end`.
            let first_index = window.regions.partition_point(|r| r.end <= start);
            let mut covered = window.regions[first_index..]
                .iter()
                .take_while(|r| r.start < end);
            let first = covered
                .next()
                .expect("matched bytes must belong to a region");
            let mut stack = false;
            let mut first_open = None;
            for region in std::iter::once(first).chain(covered) {
                let in_stack = region.name == "[stack]"
                    || (region.start <= window.here && window.here < region.end);
                stack |= in_stack;
                if !in_stack && region.locked_kb == 0 && first_open.is_none() {
                    first_open = Some(region);
                }
            }
            if let Some(open) = first_open {
                hits.open += 1;
                // Count every hit, but record
                // each region only once.
                let place = format!("{} @{:#x}", open.name, open.start);
                if hits.places.last() != Some(&place) {
                    hits.places.push(place);
                }
            } else if stack {
                hits.stack += 1;
            } else {
                hits.locked += 1;
            }
        }
    }
}

fn read_chunk(
    read: &mut impl FnMut(u64, &mut [u8]) -> std::io::Result<()>,
    region: &Region,
    off: usize,
    chunk: &mut [u8],
) -> std::io::Result<()> {
    read(region.start + off as u64, chunk).map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!(
                "{} [{:#x}..{:#x}) chunk {:#x}: {error}",
                region.name,
                region.start,
                region.end,
                region.start + off as u64
            ),
        )
    })
}

fn held_overlap(
    regions: &[Region],
    index: usize,
    off: usize,
    chunk: usize,
    overlap: usize,
) -> usize {
    let region = &regions[index];
    let continues = off + chunk < (region.end - region.start) as usize
        || regions
            .get(index + 1)
            .is_some_and(|next| next.start == region.end);
    if continues { overlap } else { 0 }
}

pub(crate) fn scan_regions(
    regions: &[Region],
    needles: &[&[u8]],
    mut read: impl FnMut(u64, &mut [u8]) -> std::io::Result<()>,
) -> std::io::Result<Vec<Hits>> {
    let marker = 0u8;
    let here = std::hint::black_box(&raw const marker) as usize as u64;
    let mut all = vec![Hits::default(); needles.len()];
    let width = needles.iter().map(|n| n.len()).max().unwrap_or(1);
    assert!(needles.iter().all(|n| !n.is_empty()));
    // Lookup needs sorted, disjoint regions.
    assert!(
        regions.windows(2).all(|w| w[0].end <= w[1].start),
        "regions not sorted"
    );
    let overlap = width - 1;
    let mut buf = vec![0u8; (1 << 20) + overlap];
    let mut carry = 0usize;
    let mut previous: Option<&Region> = None;
    for (index, r) in regions.iter().enumerate() {
        if previous.is_none_or(|p| p.end != r.start) {
            carry = 0;
        }
        let len = (r.end - r.start) as usize;
        let mut off = 0usize;
        while off < len {
            let n = (len - off).min(1 << 20);
            if let Err(error) = read_chunk(&mut read, r, off, &mut buf[carry..carry + n]) {
                zeroize::Zeroize::zeroize(&mut buf);
                return Err(error);
            }
            let available = carry + n;
            let hold = held_overlap(regions, index, off, n, overlap).min(available);
            let count_until = available - hold;
            classify_matches(
                &mut all,
                needles,
                &buf[..available],
                count_until,
                &Window {
                    start: r.start + off as u64 - carry as u64,
                    regions,
                    here,
                },
            );
            buf.copy_within(count_until..available, 0);
            zeroize::Zeroize::zeroize(&mut buf[hold..available]);
            carry = hold;
            off += n;
            previous = Some(r);
        }
    }
    zeroize::Zeroize::zeroize(&mut buf);
    Ok(all)
}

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

#[cfg(test)]
#[path = "residue_tests.rs"]
mod tests;

/// Spawned threads get at least this much stack; less means the mapping is split and the search would miss a part.
const THREAD_STACK: u64 = 2 << 20;

/// More than glibc puts above the first frame of a thread: thread-local variables and its own thread data.
const THREAD_DATA: u64 = 64 << 10;

thread_local! {
    static ABOVE_ALL_FRAMES: u8 = const { 0 };
}

/// Bounds of the calling thread's stack: from the guard page up to the thread-local variables, which glibc puts above
/// the first frame. The end of the mapping is no bound, the kernel can merge it with a neighbour. The main thread's
/// stack still grows, so its range reaches down to the next mapping.
fn own_stack() -> (u64, u64) {
    let marker = 0u8;
    let here = std::hint::black_box(&raw const marker) as usize as u64;
    let regions = linux_read::readable_regions().0;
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
    for region in linux_read::readable_regions().0 {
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
