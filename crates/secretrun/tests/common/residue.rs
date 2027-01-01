//! Residue search in the own process memory: counts hits of a pattern in locked pages, in all other pages and in
//! the stack of the calling thread. The pattern is only passed inverted so that it never appears in memory itself.
//! Read buffers are overwritten after each chunk.

// Test helper: unwrap deliberately allowed.
#![allow(
    dead_code,
    unused_imports,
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

#[cfg(target_os = "linux")]
#[path = "residue_guard.rs"]
mod guard;

#[cfg(target_os = "linux")]
#[path = "residue_linux_read.rs"]
mod linux_read;

#[cfg(target_os = "linux")]
#[path = "residue_linux_stack.rs"]
mod linux_stack;

#[cfg(windows)]
#[path = "residue_windows_read.rs"]
mod windows_read;

#[cfg(target_os = "linux")]
pub use linux_read::{scan, sealed_contains};
#[cfg(target_os = "linux")]
pub use linux_stack::StackProbe;
#[cfg(windows)]
pub use windows_read::scan;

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

#[cfg(all(test, target_os = "linux"))]
#[path = "residue_tests.rs"]
mod tests;

#[cfg(all(test, windows))]
#[path = "residue_windows_tests.rs"]
mod windows_tests;
