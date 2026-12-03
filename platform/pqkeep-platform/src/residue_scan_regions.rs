//! DE: Lesenaht und Regionsgrenzen für den Windows-Rückstandsscanner.
//! EN: Read seam and region boundaries for the Windows residue scanner.

use super::{BATCH_PAGES, Hits, PAGE, locked_flags, read_own, wipe};
use std::io;

/// DE: Anfangspositionen aller Treffer, die vor `batch_len` beginnen (der Rest gehört zum nächsten Abschnitt).
/// EN: Start offsets of all hits beginning before `batch_len` (the rest belongs to the next chunk).
pub(super) fn find_starts(chunk: &[u8], batch_len: usize, inverted: &[u8]) -> Vec<usize> {
    if inverted.is_empty() || chunk.len() < inverted.len() {
        return Vec::new();
    }
    chunk
        .windows(inverted.len())
        .enumerate()
        .filter(|(at, w)| *at < batch_len && w.iter().zip(inverted).all(|(a, b)| !a == *b))
        .map(|(at, _)| at)
        .collect()
}

fn record_hit(
    hits: &mut Hits,
    stack: (usize, usize),
    address: usize,
    parts: impl IntoIterator<Item = (usize, usize, bool)>,
) {
    let mut touches_stack = false;
    let mut open_outside_stack = false;
    for (start, end, locked) in parts {
        if start >= end {
            continue;
        }
        touches_stack |= start < stack.1 && stack.0 < end;
        open_outside_stack |= !locked && (start < stack.0 || end > stack.1);
    }
    if open_outside_stack {
        hits.open += 1;
        hits.places.push(format!("{address:#x}"));
    } else if touches_stack {
        hits.stack += 1;
    } else {
        hits.locked += 1;
    }
}

pub(super) struct Scanner {
    pub(super) needles: Vec<Vec<u8>>,
    pub(super) stack: (usize, usize),
    pub(super) buf: Vec<u8>,
    pub(super) hits: Vec<Hits>,
    pub(super) tail: Vec<u8>,
    pub(super) tail_end: usize,
    pub(super) tail_locked: bool,
}

impl Drop for Scanner {
    fn drop(&mut self) {
        wipe(&mut self.buf);
        wipe(&mut self.tail);
    }
}

impl Scanner {
    pub(super) fn clear_tail(&mut self) {
        wipe(&mut self.tail);
        self.tail.clear();
        self.tail_end = 0;
        self.tail_locked = false;
    }

    pub(super) fn region(&mut self, base: usize, pages: usize) -> io::Result<()> {
        self.region_with(base, pages, read_own, locked_flags)
    }

    pub(super) fn region_count_only(&mut self, base: usize, pages: usize) -> io::Result<()> {
        self.region_count_only_with(base, pages, read_own)
    }

    pub(super) fn region_count_only_with(
        &mut self,
        base: usize,
        pages: usize,
        read: impl FnMut(usize, &mut [u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        // DE/EN: count sums every category, so lock metadata cannot affect its result.
        self.region_with(base, pages, read, |_, _, count| Ok(vec![false; count]))
    }

    pub(super) fn region_with(
        &mut self,
        base: usize,
        pages: usize,
        mut read: impl FnMut(usize, &mut [u8]) -> io::Result<()>,
        mut flags_for: impl FnMut(usize, usize, usize) -> io::Result<Vec<bool>>,
    ) -> io::Result<()> {
        let result = self.region_with_inner(base, pages, &mut read, &mut flags_for);
        if result.is_err() {
            self.clear_tail();
        }
        result
    }

    fn region_with_inner(
        &mut self,
        base: usize,
        pages: usize,
        read: &mut impl FnMut(usize, &mut [u8]) -> io::Result<()>,
        flags_for: &mut impl FnMut(usize, usize, usize) -> io::Result<Vec<bool>>,
    ) -> io::Result<()> {
        let overlap = self
            .needles
            .iter()
            .map(Vec::len)
            .max()
            .unwrap_or(1)
            .saturating_sub(1);
        let mut done = 0;
        while done < pages {
            let batch = (pages - done).min(BATCH_PAGES);
            let batch_bytes = batch * PAGE;
            let want = ((pages - done) * PAGE).min(batch_bytes + overlap);
            let start = base + done * PAGE;
            if let Err(error) = read(start, &mut self.buf[..want]) {
                wipe(&mut self.buf[..want]);
                return Err(error);
            }
            let flags = match flags_for(base, done, want.div_ceil(PAGE)) {
                Ok(flags) => flags,
                Err(error) => {
                    wipe(&mut self.buf[..want]);
                    return Err(error);
                }
            };
            if flags.len() != want.div_ceil(PAGE) {
                wipe(&mut self.buf[..want]);
                return Err(io::Error::other("incomplete working-set classification"));
            }
            if done == 0 {
                self.classify_boundary(base, want, &flags);
            }
            self.classify(start, want, batch_bytes, &flags);
            if done + batch == pages && overlap > 0 {
                self.save_tail(base, pages, overlap, want, &flags);
            }
            wipe(&mut self.buf[..want]);
            done += batch;
        }
        Ok(())
    }

    fn save_tail(
        &mut self,
        base: usize,
        pages: usize,
        overlap: usize,
        want: usize,
        flags: &[bool],
    ) {
        let size = (pages * PAGE).min(overlap);
        self.clear_tail();
        self.tail
            .extend(self.buf[want - size..want].iter().map(|b| !b));
        self.tail_end = base + pages * PAGE;
        self.tail_locked = flags.last().copied().unwrap_or(false);
    }

    fn classify_boundary(&mut self, base: usize, got: usize, flags: &[bool]) {
        if self.tail_end != base || self.tail.is_empty() {
            wipe(&mut self.tail);
            self.tail.clear();
            return;
        }
        let carry = self.tail.len();
        for (needle, hits) in self.needles.iter().zip(&mut self.hits) {
            for at in 0..carry {
                let first = (carry - at).min(needle.len());
                let rest = needle.len() - first;
                if rest == 0 || rest > got {
                    continue;
                }
                if self.tail[at..at + first] != needle[..first]
                    || !self.buf[..rest]
                        .iter()
                        .zip(&needle[first..])
                        .all(|(a, b)| !a == *b)
                {
                    continue;
                }
                let address = base - carry + at;
                record_hit(
                    hits,
                    self.stack,
                    address,
                    [
                        (address, base, self.tail_locked),
                        (base, base + rest, flags.first().copied().unwrap_or(false)),
                    ],
                );
            }
        }
        wipe(&mut self.tail);
        self.tail.clear();
    }

    fn classify(&mut self, start: usize, got: usize, batch_bytes: usize, flags: &[bool]) {
        for (needle, slot) in self.needles.iter().zip(self.hits.iter_mut()) {
            for at in find_starts(&self.buf[..got], batch_bytes, needle) {
                let (first, last) = (at / PAGE, (at + needle.len() - 1) / PAGE);
                let address = start + at;
                record_hit(
                    slot,
                    self.stack,
                    address,
                    (first..=last).map(|p| {
                        let page = start + p * PAGE;
                        (
                            address.max(page),
                            (address + needle.len()).min(page + PAGE),
                            flags.get(p).copied().unwrap_or(false),
                        )
                    }),
                );
            }
        }
    }
}
