//! DE: Rückstandssuche im eigenen Prozessspeicher: zählt Treffer eines Musters in gesperrten Seiten, in allen
//! übrigen Seiten und im Stack des aufrufenden Threads. Das Muster wird nur invertiert übergeben, damit es selbst
//! nirgends im Speicher steht. Lesepuffer werden nach jedem Abschnitt überschrieben.
//! EN: Residue search in the own process memory: counts hits of a pattern in locked pages, in all other pages and in
//! the stack of the calling thread. The pattern is only passed inverted so that it never appears in memory itself.
//! Read buffers are overwritten after each chunk.

// DE: Test-Hilfe: unwrap bewusst erlaubt. EN: Test helper: unwrap deliberately allowed.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

/// DE: Treffer je Kategorie. EN: Hits per category.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Hits {
    /// DE: In gesperrten Seiten (erlaubt). EN: In locked pages (allowed).
    pub locked: usize,
    /// DE: Außerhalb gesperrter Seiten (Fund). EN: Outside locked pages (finding).
    pub open: usize,
    /// DE: Im Stack des aufrufenden Threads (nicht bewertet). EN: In the calling thread's stack (not judged).
    pub stack: usize,
    /// DE: Fundorte außerhalb gesperrter Seiten. EN: Where hits outside locked pages were found.
    pub places: Vec<String>,
}

/// DE: Invertiert die Bytes (so liegt das echte Muster nie im Speicher). EN: Inverts the bytes.
pub fn inverted(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| !b).collect()
}

fn matches(window: &[u8], inverted: &[u8]) -> bool {
    window.iter().zip(inverted).all(|(a, b)| !a == *b)
}

#[cfg(target_os = "linux")]
pub(crate) struct Region {
    name: String,
    start: u64,
    end: u64,
    locked_kb: u64,
}

/// DE: Beschreibbare Speicherbereiche samt Gesperrt-Größe aus /proc/self/smaps.
/// EN: Writable memory regions with their locked size from /proc/self/smaps.
#[cfg(target_os = "linux")]
fn stable_snapshot(mut read: impl FnMut(&mut String)) -> String {
    let mut text = String::with_capacity(1 << 20);
    for _ in 0..4 {
        text.clear();
        let capacity = text.capacity();
        read(&mut text);
        // DE/EN: Eine Reallokation während des Lesens kann eine bereits gelistete VMA entfernen.
        if text.capacity() == capacity {
            return text;
        }
    }
    panic!("smaps snapshot buffer did not stabilize");
}

#[cfg(target_os = "linux")]
fn stable_smaps() -> String {
    use std::io::Read;

    stable_snapshot(|text| {
        std::fs::File::open("/proc/self/smaps")
            .unwrap()
            .read_to_string(text)
            .unwrap();
    })
}

#[cfg(target_os = "linux")]
fn regions() -> (Vec<Region>, String) {
    let text = stable_smaps();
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
    // DE/EN: Der smaps-String ist selbst Teil der Momentaufnahme und muss bis nach dem Scan leben.
    (regions, text)
}

/// DE: Durchsucht den Prozess in einem Durchgang nach allen (invertierten) Mustern; ein Ergebnis je Muster.
/// EN: Scans the process in one pass for all (inverted) patterns; one result per pattern.
#[cfg(target_os = "linux")]
pub fn scan(needles: &[&[u8]]) -> Vec<Hits> {
    use std::fs::File;

    let mem = File::open("/proc/self/mem").unwrap();
    let (regions, snapshot) = regions();
    let result = scan_regions(&regions, needles, |at, buf| read_mem_exact(&mem, at, buf));
    let result = result.map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!(
                "{error}; smaps buffer [{:#x}..{:#x})",
                snapshot.as_ptr() as usize,
                snapshot.as_ptr() as usize + snapshot.capacity()
            ),
        )
    });
    std::hint::black_box(&snapshot);
    result.expect("incomplete scan of own process memory")
}

#[cfg(target_os = "linux")]
fn read_mem_exact(mem: &std::fs::File, at: u64, buf: &mut [u8]) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;

    let mut filled = 0;
    while filled < buf.len() {
        let address = at + filled as u64;
        match mem.read_at(&mut buf[filled..], address) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!("short process-memory read at {address:#x}"),
                ));
            }
            Ok(n) => filled += n,
            Err(error) => {
                return Err(std::io::Error::new(
                    error.kind(),
                    format!("process-memory read at {address:#x}: {error}"),
                ));
            }
        }
    }
    Ok(())
}

/// DE: Testbare Lesenaht; jeder fehlende Bytewert macht die ganze Messung ungültig.
/// EN: Injectable read seam; any missing byte invalidates the entire measurement.
#[cfg(target_os = "linux")]
struct Window<'a> {
    carry: usize,
    previous: Option<&'a Region>,
    region: &'a Region,
    here: u64,
}

#[cfg(target_os = "linux")]
fn classify_matches(
    all: &mut [Hits],
    needles: &[&[u8]],
    buf: &[u8],
    count_until: usize,
    window: &Window<'_>,
) {
    for (hits, needle) in all.iter_mut().zip(needles) {
        for at in 0..count_until.min(buf.len().saturating_sub(needle.len() - 1)) {
            if !matches(&buf[at..at + needle.len()], needle) {
                continue;
            }
            let first = if at < window.carry {
                window.previous.unwrap_or(window.region)
            } else {
                window.region
            };
            let last = if at + needle.len() <= window.carry {
                first
            } else {
                window.region
            };
            let first_stack =
                first.name == "[stack]" || (first.start <= window.here && window.here < first.end);
            let last_stack =
                last.name == "[stack]" || (last.start <= window.here && window.here < last.end);
            if first_stack || last_stack {
                hits.stack += 1;
            } else if first.locked_kb > 0 && last.locked_kb > 0 {
                hits.locked += 1;
            } else {
                hits.open += 1;
                hits.places
                    .push(format!("{} @{:#x}", first.name, first.start));
            }
        }
    }
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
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
                    carry,
                    previous,
                    region: r,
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

#[cfg(windows)]
pub fn scan(needles: &[&[u8]]) -> Vec<Hits> {
    pqkeep_platform::residue_scan::scan(needles)
        .expect("incomplete Windows residue scan")
        .into_iter()
        .map(|f| Hits {
            locked: f.locked,
            open: f.open,
            stack: f.stack,
            places: f.places,
        })
        .collect()
}

/// DE: Sucht gezielt im Stack des aufrufenden Threads (auch unterhalb des Stackzeigers). Bereichsgrenzen und Puffer
/// werden früh angelegt, damit die Suche selbst den Stack kaum benutzt.
/// EN: Searches the calling thread's stack (also below the stack pointer). Bounds and buffer are set up early so the
/// search itself barely uses the stack.
#[cfg(target_os = "linux")]
pub struct StackProbe {
    start: u64,
    end: u64,
    mem: std::fs::File,
    buf: Vec<u8>,
}

#[cfg(target_os = "linux")]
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
        let (start, bytes) = pqkeep_platform::stack_fixture::current_stack_range()
            .expect("query own thread stack bounds");
        Self {
            start: start as u64,
            end: (start + bytes) as u64,
            mem: std::fs::File::open("/proc/self/mem").unwrap(),
            buf: vec![0u8; 1 << 20],
        }
    }

    pub fn count(&mut self, inverted: &[u8]) -> usize {
        use std::os::unix::fs::FileExt;
        assert!(!inverted.is_empty() && inverted.len() <= self.buf.len());
        let mut found = 0;
        let mapped = stack_mappings(self.start, self.end);
        assert!(!mapped.is_empty(), "no readable own stack mapping");
        for (start, end) in mapped {
            let mut at = start;
            while at < end {
                let n = ((end - at) as usize).min(self.buf.len());
                // DE: Unvollständige Messung ist ein Fehler, niemals ein Nulltreffer.
                // EN: An incomplete measurement is an error, never a zero match.
                self.mem
                    .read_exact_at(&mut self.buf[..n], at)
                    .expect("read actual own stack mapping");
                found += self.buf[..n]
                    .windows(inverted.len())
                    .filter(|w| matches(w, inverted))
                    .count();
                zeroize::Zeroize::zeroize(&mut self.buf[..n]);
                if at + n as u64 >= end {
                    break;
                }
                at += (n - (inverted.len() - 1)) as u64;
            }
        }
        found
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "residue_tests.rs"]
mod tests;

// DE: Nur aktuelle lesbare Stackteile; benachbarte VMA-Teile zusammenführen, damit
// ein Muster über eine Sperr-/VMA-Grenze hinweg nicht verloren geht.
// EN: Current readable stack parts only; merge adjacent VMAs so patterns spanning
// a lock/VMA boundary are not lost. Never include a neighboring heap allocation.
#[cfg(target_os = "linux")]
fn stack_mappings(low: u64, high: u64) -> Vec<(u64, u64)> {
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for region in regions().0 {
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

#[cfg(windows)]
pub struct StackProbe(pqkeep_platform::residue_scan::StackProbe);

#[cfg(windows)]
impl StackProbe {
    pub fn new() -> Self {
        Self(pqkeep_platform::residue_scan::StackProbe::new())
    }

    pub fn count(&mut self, inverted: &[u8]) -> usize {
        self.0
            .count(inverted)
            .expect("incomplete Windows stack scan")
    }
}
