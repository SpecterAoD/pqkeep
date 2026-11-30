//! DE: Nur für Rückstandstests: zählt Treffer invertiert übergebener Muster im eigenen Prozessspeicher, getrennt nach
//! gesperrten Seiten (Working-Set-Bit `Locked`), übrigen Seiten und Stack des aufrufenden Threads. Gelesen wird über
//! das Betriebssystem (`ReadProcessMemory`) in einen eigenen, initialisierten Puffer, der nach jedem Abschnitt
//! überschrieben wird; Treffer über Abschnittsgrenzen hinweg werden mit Überlappung gefunden.
//! EN: Residue tests only: counts hits of inverted patterns in the own process memory, split into locked pages
//! (working-set bit `Locked`), other pages and the calling thread's stack. Memory is read through the operating system
//! (`ReadProcessMemory`) into an owned, initialised buffer that is overwritten after each chunk; hits spanning chunk
//! boundaries are found by overlapping reads.

use core::ffi::c_void;
use core::mem::{size_of, zeroed};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    PAGE_GUARD, PAGE_NOACCESS, PAGE_READWRITE, PAGE_WRITECOPY, VirtualQuery,
};
use windows_sys::Win32::System::ProcessStatus::{
    K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThreadStackLimits};

const PAGE: usize = 4096;
const BATCH_PAGES: usize = 4096;
// DE: Bit 22 von PSAPI_WORKING_SET_EX_BLOCK ist `Locked`. EN: Bit 22 of PSAPI_WORKING_SET_EX_BLOCK is `Locked`.
const LOCKED_SHIFT: u32 = 22;

/// DE: Treffer je Kategorie. EN: Hits per category.
#[derive(Debug, Default, Clone)]
pub struct Hits {
    /// DE: In gesperrten Seiten. EN: In locked pages.
    pub locked: usize,
    /// DE: Außerhalb gesperrter Seiten (auch teilweise). EN: Outside locked pages (also partly).
    pub open: usize,
    /// DE: Im Stack des aufrufenden Threads. EN: In the calling thread's stack.
    pub stack: usize,
    /// DE: Fundorte außerhalb gesperrter Seiten. EN: Where hits outside locked pages were found.
    pub places: Vec<String>,
}

/// DE: Anfangspositionen aller Treffer, die vor `batch_len` beginnen (der Rest gehört zum nächsten Abschnitt).
/// EN: Start offsets of all hits beginning before `batch_len` (the rest belongs to the next chunk).
fn find_starts(chunk: &[u8], batch_len: usize, inverted: &[u8]) -> Vec<usize> {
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

fn locked_flags(base: usize, first: usize, pages: usize) -> Vec<bool> {
    // SAFETY: Die Struktur besteht aus Zeigern/Ganzzahlen; Nullbytes sind ein gültiger Anfangswert.
    let zero: PSAPI_WORKING_SET_EX_INFORMATION = unsafe { zeroed() };
    let mut info = vec![zero; pages];
    for (i, item) in info.iter_mut().enumerate() {
        item.VirtualAddress = (base + (first + i) * PAGE) as *mut c_void;
    }
    let bytes = u32::try_from(pages * size_of::<PSAPI_WORKING_SET_EX_INFORMATION>()).unwrap_or(0);
    // SAFETY: `info` hat genau `pages` initialisierte Einträge; der Aufruf schreibt nur deren Attribute.
    let ok = unsafe {
        K32QueryWorkingSetEx(
            GetCurrentProcess(),
            info.as_mut_ptr().cast::<c_void>(),
            bytes,
        )
    } != 0;
    // SAFETY: Die Union wurde vom Aufruf (oder mit Nullen) vollständig als Ganzzahl initialisiert.
    info.iter()
        .map(|item| ok && (unsafe { item.VirtualAttributes.Flags } >> LOCKED_SHIFT) & 1 == 1)
        .collect()
}

/// DE: Liest über das Betriebssystem in `buf`; liefert die Zahl gelesener Bytes (auch bei Teilerfolg).
/// EN: Reads through the operating system into `buf`; returns the number of bytes read (also on partial success).
fn read_own(addr: usize, buf: &mut [u8]) -> usize {
    let mut got = 0usize;
    // SAFETY: `buf` ist ein gültiger, initialisierter Puffer der angegebenen Länge; das Betriebssystem prüft die Quelle.
    unsafe {
        ReadProcessMemory(
            GetCurrentProcess(),
            addr as *const c_void,
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len(),
            &raw mut got,
        );
    }
    got.min(buf.len())
}

fn wipe(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` ist eine gültige, ausgerichtete Zieladresse; die flüchtige Schreibung verhindert das Wegoptimieren.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

struct Scanner<'a> {
    needles: &'a [&'a [u8]],
    stack: (usize, usize),
    buf: Vec<u8>,
    hits: Vec<Hits>,
}

impl Scanner<'_> {
    fn region(&mut self, base: usize, pages: usize) {
        let overlap = self
            .needles
            .iter()
            .map(|n| n.len())
            .max()
            .unwrap_or(1)
            .saturating_sub(1);
        let mut done = 0;
        while done < pages {
            let batch = (pages - done).min(BATCH_PAGES);
            let batch_bytes = batch * PAGE;
            let want = ((pages - done) * PAGE).min(batch_bytes + overlap);
            let start = base + done * PAGE;
            let got = read_own(start, &mut self.buf[..want]);
            let flags = locked_flags(base, done, got.div_ceil(PAGE));
            self.classify(start, got, batch_bytes, &flags);
            wipe(&mut self.buf[..got]);
            done += batch;
        }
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

/// DE: Durchsucht den eigenen Prozess in einem Durchgang nach allen invertierten Mustern (ein Ergebnis je Muster).
/// EN: Scans the own process in one pass for all inverted patterns (one result per pattern).
#[must_use]
pub fn scan(needles: &[&[u8]]) -> Vec<Hits> {
    let (mut stack_low, mut stack_high) = (0usize, 0usize);
    // SAFETY: Beide Zeiger zeigen auf gültige lokale Variablen.
    unsafe { GetCurrentThreadStackLimits(&raw mut stack_low, &raw mut stack_high) };
    let overlap = needles.iter().map(|n| n.len()).max().unwrap_or(1);
    let mut scanner = Scanner {
        needles,
        stack: (stack_low, stack_high),
        buf: vec![0u8; BATCH_PAGES * PAGE + overlap],
        hits: vec![Hits::default(); needles.len()],
    };
    let mut addr = 0usize;
    loop {
        // SAFETY: Nullbytes sind ein gültiger Anfangswert für diese reine Ganzzahl-/Zeigerstruktur.
        let mut info: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
        // SAFETY: `info` ist ein gültiges Ziel der angegebenen Größe; die Abfrage liest keinen Speicherinhalt.
        let got = unsafe {
            VirtualQuery(
                addr as *const c_void,
                &raw mut info,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if got == 0 {
            break;
        }
        let (base, size) = (info.BaseAddress as usize, info.RegionSize);
        addr = base.saturating_add(size);
        let writable = info.Protect
            & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)
            != 0;
        if info.State == MEM_COMMIT && writable && info.Protect & (PAGE_GUARD | PAGE_NOACCESS) == 0
        {
            scanner.region(base, size / PAGE);
        }
    }
    scanner.hits
}

#[cfg(test)]
mod tests {
    use super::find_starts;

    fn inv(bytes: &[u8]) -> Vec<u8> {
        bytes.iter().map(|b| !b).collect()
    }

    #[test]
    fn hit_spanning_the_batch_boundary_is_found_exactly_once() {
        let needle = [1u8, 2, 3, 4];
        let mut chunk = vec![0u8; 20];
        // DE: Treffer beginnt bei 14 und reicht in die Überlappung (Abschnitt = 16 Bytes).
        chunk[14..18].copy_from_slice(&needle);
        assert_eq!(find_starts(&chunk, 16, &inv(&needle)), vec![14]);
        // DE: Im nächsten Abschnitt (beginnt bei 16) liegt der Treffer vor dessen Anfang und zählt nicht erneut.
        assert_eq!(
            find_starts(&chunk[16..], 16, &inv(&needle)),
            Vec::<usize>::new()
        );
    }

    #[test]
    fn hit_starting_in_the_overlap_belongs_to_the_next_chunk() {
        let needle = [9u8, 8, 7];
        let mut chunk = vec![0u8; 18];
        chunk[16..].copy_from_slice(&needle[..2]);
        assert_eq!(find_starts(&chunk, 16, &inv(&needle)), Vec::<usize>::new());
    }
}
