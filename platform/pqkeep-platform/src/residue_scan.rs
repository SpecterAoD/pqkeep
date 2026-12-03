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
use std::io;
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    PAGE_GUARD, PAGE_NOACCESS, PAGE_READWRITE, PAGE_WRITECOPY, VirtualQuery,
};
use windows_sys::Win32::System::ProcessStatus::{
    K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION,
};
use windows_sys::Win32::System::SystemInformation::{GetNativeSystemInfo, SYSTEM_INFO};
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

fn locked_flags(base: usize, first: usize, pages: usize) -> io::Result<Vec<bool>> {
    // SAFETY: Die Struktur besteht aus Zeigern/Ganzzahlen; Nullbytes sind ein gültiger Anfangswert.
    let zero: PSAPI_WORKING_SET_EX_INFORMATION = unsafe { zeroed() };
    let mut info = vec![zero; pages];
    for (i, item) in info.iter_mut().enumerate() {
        item.VirtualAddress = (base + (first + i) * PAGE) as *mut c_void;
    }
    let bytes = u32::try_from(pages * size_of::<PSAPI_WORKING_SET_EX_INFORMATION>())
        .map_err(|_| io::Error::other("working-set query too large"))?;
    // SAFETY: `info` hat genau `pages` initialisierte Einträge; der Aufruf schreibt nur deren Attribute.
    let ok = unsafe {
        K32QueryWorkingSetEx(
            GetCurrentProcess(),
            info.as_mut_ptr().cast::<c_void>(),
            bytes,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Die Union wurde vom Aufruf (oder mit Nullen) vollständig als Ganzzahl initialisiert.
    info.iter()
        .map(|item| {
            // SAFETY: Der OS-Aufruf hat den Attributblock initialisiert.
            let bits = unsafe { item.VirtualAttributes.Flags };
            if bits & 1 == 0 {
                return Err(io::Error::other("incomplete working-set classification"));
            }
            Ok((bits >> LOCKED_SHIFT) & 1 == 1)
        })
        .collect()
}

/// DE: Liest genau `buf.len()` Bytes; Fehler und Teillesen machen die Messung ungültig.
/// EN: Reads exactly `buf.len()` bytes; errors and short reads invalidate the measurement.
fn checked_read(
    buf: &mut [u8],
    read: impl FnOnce(&mut [u8]) -> io::Result<usize>,
) -> io::Result<()> {
    let result = read(buf);
    let incomplete = !matches!(&result, Ok(got) if *got == buf.len());
    if incomplete {
        wipe(buf);
    }
    let got = result?;
    if got != buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("incomplete process-memory read: {got}/{} bytes", buf.len()),
        ));
    }
    Ok(())
}

fn read_own(addr: usize, buf: &mut [u8]) -> io::Result<()> {
    checked_read(buf, |chunk| {
        let mut got = 0usize;
        // SAFETY: `chunk` ist ein gültiger, initialisierter Puffer; das Betriebssystem prüft die Quelle.
        let ok = unsafe {
            ReadProcessMemory(
                GetCurrentProcess(),
                addr as *const c_void,
                chunk.as_mut_ptr().cast::<c_void>(),
                chunk.len(),
                &raw mut got,
            )
        };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(got)
        }
    })
}

fn wipe(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` ist eine gültige, ausgerichtete Zieladresse; die flüchtige Schreibung verhindert das Wegoptimieren.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[path = "residue_scan_regions.rs"]
mod regions;
use regions::Scanner;
#[cfg(test)]
use regions::find_starts;

fn query_with(
    addr: usize,
    query: impl FnOnce(usize, &mut MEMORY_BASIC_INFORMATION) -> usize,
) -> io::Result<MEMORY_BASIC_INFORMATION> {
    // SAFETY: Nullbytes sind für die reine Zeiger-/Ganzzahlstruktur gültig.
    let mut info: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
    if query(addr, &mut info) == 0 {
        return Err(io::Error::other("incomplete scan: VirtualQuery failed"));
    }
    Ok(info)
}

fn query_at(addr: usize) -> io::Result<MEMORY_BASIC_INFORMATION> {
    query_with(addr, |at, info| {
        // SAFETY: `info` ist ein gültiges Ziel; die Abfrage liest keinen Speicherinhalt.
        unsafe {
            VirtualQuery(
                at as *const c_void,
                info,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        }
    })
}

/// DE: Durchsucht den eigenen Prozess in einem Durchgang nach allen invertierten Mustern (ein Ergebnis je Muster).
/// EN: Scans the own process in one pass for all inverted patterns (one result per pattern).
///
/// # Errors
/// Returns an error if a region cannot be queried, read completely, or classified.
pub fn scan(needles: &[&[u8]]) -> io::Result<Vec<Hits>> {
    if needles.iter().any(|n| n.is_empty() || n.len() > PAGE) {
        return Err(io::Error::other("invalid residue pattern length"));
    }
    let (mut stack_low, mut stack_high) = (0usize, 0usize);
    // SAFETY: Beide Zeiger zeigen auf gültige lokale Variablen.
    unsafe { GetCurrentThreadStackLimits(&raw mut stack_low, &raw mut stack_high) };
    let overlap = needles.iter().map(|n| n.len()).max().unwrap_or(1);
    let mut scanner = Scanner {
        needles: needles.iter().map(|n| n.to_vec()).collect(),
        stack: (stack_low, stack_high),
        buf: vec![0u8; BATCH_PAGES * PAGE + overlap],
        hits: vec![Hits::default(); needles.len()],
        tail: Vec::new(),
        tail_end: 0,
        tail_locked: false,
    };
    // SAFETY: Nullbytes sind für die reine Zeiger-/Ganzzahlstruktur gültig; der Aufruf initialisiert alle Felder.
    let mut system: SYSTEM_INFO = unsafe { zeroed() };
    // SAFETY: `system` ist eine gültige schreibbare Struktur.
    unsafe { GetNativeSystemInfo(&raw mut system) };
    let maximum = system.lpMaximumApplicationAddress as usize;
    let mut addr = 0usize;
    while addr <= maximum {
        let info = query_at(addr)?;
        let (base, size) = (info.BaseAddress as usize, info.RegionSize);
        let next = base
            .checked_add(size)
            .ok_or_else(|| io::Error::other("incomplete scan: address overflow"))?;
        if next <= addr {
            return Err(io::Error::other(
                "incomplete scan: VirtualQuery made no progress",
            ));
        }
        addr = next;
        let writable = info.Protect
            & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)
            != 0;
        if info.State == MEM_COMMIT && writable && info.Protect & (PAGE_GUARD | PAGE_NOACCESS) == 0
        {
            scanner.region(base, size / PAGE)?;
        }
    }
    wipe(&mut scanner.tail);
    wipe(&mut scanner.buf);
    Ok(std::mem::take(&mut scanner.hits))
}

/// DE: Sucht gezielt im Stack des aufrufenden Threads (auch unterhalb des Stackzeigers, soweit eingeblendet). Die
/// Grenzen werden früh festgelegt, damit die Suche selbst den Stack kaum benutzt.
/// EN: Searches the calling thread's stack (also below the stack pointer as far as committed). The bounds are fixed
/// early so that the search itself barely uses the stack.
pub struct StackProbe {
    low: usize,
    high: usize,
    scanner: Scanner,
}

impl StackProbe {
    /// DE: Legt die Grenzen des Stacks dieses Threads fest. EN: Fixes the bounds of this thread's stack.
    #[must_use]
    pub fn new() -> Self {
        let (mut low, mut high) = (0usize, 0usize);
        // SAFETY: Beide Zeiger zeigen auf gültige lokale Variablen.
        unsafe { GetCurrentThreadStackLimits(&raw mut low, &raw mut high) };
        let scanner = Scanner {
            needles: Vec::new(),
            stack: (0, 0),
            buf: vec![0u8; BATCH_PAGES * PAGE + 64],
            hits: Vec::new(),
            tail: Vec::new(),
            tail_end: 0,
            tail_locked: false,
        };
        Self { low, high, scanner }
    }

    /// DE: Zählt Treffer des invertierten Musters im eingeblendeten Teil des Stacks.
    /// EN: Counts hits of the inverted pattern in the committed part of the stack.
    /// # Errors
    /// Returns an error if a stack region cannot be queried, read completely, or classified.
    pub fn count(&mut self, inverted: &[u8]) -> io::Result<usize> {
        if inverted.is_empty() || inverted.len() > PAGE {
            return Err(io::Error::other("invalid stack residue pattern length"));
        }
        self.scanner.clear_tail();
        self.scanner.needles = vec![inverted.to_vec()];
        // DE: Puffer an die Musterlänge anpassen (Überlappung). EN: Size the buffer to the pattern length (overlap).
        let need = BATCH_PAGES * PAGE + inverted.len();
        if self.scanner.buf.len() < need {
            self.scanner.buf.resize(need, 0);
        }
        self.scanner.hits = vec![Hits::default()];
        let result = (|| {
            let mut addr = self.low;
            while addr < self.high {
                let info = query_at(addr)?;
                let (base, size) = (info.BaseAddress as usize, info.RegionSize);
                let next = base
                    .checked_add(size)
                    .ok_or_else(|| io::Error::other("incomplete stack scan: address overflow"))?;
                if next <= addr {
                    return Err(io::Error::other(
                        "incomplete stack scan: VirtualQuery made no progress",
                    ));
                }
                let end = next.min(self.high);
                addr = next;
                let usable = info.State == MEM_COMMIT
                    && info.Protect & (PAGE_READWRITE | PAGE_WRITECOPY) != 0
                    && info.Protect & (PAGE_GUARD | PAGE_NOACCESS) == 0;
                if usable {
                    let from = base.max(self.low).div_ceil(PAGE) * PAGE;
                    self.scanner
                        .region_count_only(from, (end.saturating_sub(from)) / PAGE)?;
                }
            }
            Ok(())
        })();
        self.scanner.needles.clear();
        self.scanner.clear_tail();
        result?;
        let hit = self
            .scanner
            .hits
            .first()
            .map_or(0, |h| h.locked + h.open + h.stack);
        self.scanner.hits.clear();
        Ok(hit)
    }
}

impl Default for StackProbe {
    fn default() -> Self {
        Self::new()
    }
}
#[cfg(test)]
#[path = "residue_scan_tests.rs"]
mod tests;
