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
            wipe(&mut self.buf[..want]);
            done += batch;
        }
        if pages > 0 && overlap > 0 {
            self.save_tail(base, pages, overlap, read, flags_for)?;
        }
        Ok(())
    }

    fn save_tail(
        &mut self,
        base: usize,
        pages: usize,
        overlap: usize,
        read: &mut impl FnMut(usize, &mut [u8]) -> io::Result<()>,
        flags_for: &mut impl FnMut(usize, usize, usize) -> io::Result<Vec<bool>>,
    ) -> io::Result<()> {
        let size = (pages * PAGE).min(overlap);
        let start = base + pages * PAGE - size;
        if let Err(error) = read(start, &mut self.buf[..size]) {
            wipe(&mut self.buf[..size]);
            return Err(error);
        }
        let locked = match flags_for(base, pages - 1, 1) {
            Ok(flags) if flags.len() == 1 => flags[0],
            Ok(_) => {
                wipe(&mut self.buf[..size]);
                return Err(io::Error::other("incomplete working-set classification"));
            }
            Err(error) => {
                wipe(&mut self.buf[..size]);
                return Err(error);
            }
        };
        wipe(&mut self.tail);
        self.tail.clear();
        self.tail.extend(self.buf[..size].iter().map(|b| !b));
        self.tail_end = base + pages * PAGE;
        self.tail_locked = locked;
        wipe(&mut self.buf[..size]);
        Ok(())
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
                if address >= self.stack.0 && address < self.stack.1 {
                    hits.stack += 1;
                } else if self.tail_locked && flags.first().copied().unwrap_or(false) {
                    hits.locked += 1;
                } else {
                    hits.open += 1;
                    hits.places.push(format!("{address:#x}"));
                }
            }
        }
        wipe(&mut self.tail);
        self.tail.clear();
    }

    fn classify(&mut self, start: usize, got: usize, batch_bytes: usize, flags: &[bool]) {
        for (needle, slot) in self.needles.iter().zip(self.hits.iter_mut()) {
            for at in find_starts(&self.buf[..got], batch_bytes, needle) {
                let (first, last) = (at / PAGE, (at + needle.len() - 1) / PAGE);
                let all_locked = (first..=last).all(|p| flags.get(p).copied().unwrap_or(false));
                let address = start + at;
                if address >= self.stack.0 && address < self.stack.1 {
                    slot.stack += 1;
                } else if all_locked {
                    slot.locked += 1;
                } else {
                    slot.open += 1;
                    slot.places.push(format!("{address:#x}"));
                }
            }
        }
    }
}
