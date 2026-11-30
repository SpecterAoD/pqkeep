//! DE: Nur für Rückstandstests: zählt Treffer eines (invertiert übergebenen) Musters im eigenen Prozessspeicher,
//! getrennt nach gesperrten Seiten (Working-Set-Bit `Locked`), übrigen Seiten und Stack des aufrufenden Threads.
//! EN: Residue tests only: counts hits of an (inverted) pattern in the own process memory, split into locked pages
//! (working-set bit `Locked`), other pages and the calling thread's stack.

use core::ffi::c_void;
use core::mem::{size_of, zeroed};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    PAGE_GUARD, PAGE_NOACCESS, PAGE_READWRITE, PAGE_WRITECOPY, VirtualQuery,
};
use windows_sys::Win32::System::ProcessStatus::{
    K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThreadStackLimits};

const PAGE: usize = 4096;
const BATCH: usize = 4096;
// DE: Bit 22 von PSAPI_WORKING_SET_EX_BLOCK ist `Locked`. EN: Bit 22 of PSAPI_WORKING_SET_EX_BLOCK is `Locked`.
const LOCKED_SHIFT: u32 = 22;

/// DE: Treffer je Kategorie. EN: Hits per category.
#[derive(Debug, Default, Clone)]
pub struct Hits {
    /// DE: In gesperrten Seiten. EN: In locked pages.
    pub locked: usize,
    /// DE: Außerhalb gesperrter Seiten. EN: Outside locked pages.
    pub open: usize,
    /// DE: Im Stack des aufrufenden Threads. EN: In the calling thread's stack.
    pub stack: usize,
    /// DE: Fundorte außerhalb gesperrter Seiten. EN: Where hits outside locked pages were found.
    pub places: Vec<String>,
}

fn count(bytes: &[u8], inverted: &[u8]) -> usize {
    if inverted.is_empty() {
        return 0;
    }
    bytes
        .windows(inverted.len())
        .filter(|w| w.iter().zip(inverted).all(|(a, b)| !a == *b))
        .count()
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

/// DE: Durchsucht den eigenen Prozess in einem Durchgang nach allen invertierten Mustern (ein Ergebnis je Muster).
/// EN: Scans the own process in one pass for all inverted patterns (one result per pattern).
#[must_use]
pub fn scan(needles: &[&[u8]]) -> Vec<Hits> {
    let (mut stack_low, mut stack_high) = (0usize, 0usize);
    // SAFETY: Beide Zeiger zeigen auf gültige lokale Variablen.
    unsafe { GetCurrentThreadStackLimits(&raw mut stack_low, &raw mut stack_high) };
    let mut hits = vec![Hits::default(); needles.len()];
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
        if info.State != MEM_COMMIT || !writable || info.Protect & (PAGE_GUARD | PAGE_NOACCESS) != 0
        {
            continue;
        }
        scan_region(
            base,
            size / PAGE,
            needles,
            (stack_low, stack_high),
            &mut hits,
        );
    }
    hits
}

fn scan_region(
    base: usize,
    pages: usize,
    needles: &[&[u8]],
    stack: (usize, usize),
    hits: &mut [Hits],
) {
    let mut done = 0;
    while done < pages {
        let n = (pages - done).min(BATCH);
        let flags = locked_flags(base, done, n);
        let mut i = 0;
        while i < n {
            let mut j = i;
            while j < n && flags[j] == flags[i] {
                j += 1;
            }
            let start = base + (done + i) * PAGE;
            // SAFETY: Der Bereich ist zugesichert (MEM_COMMIT), beschreibbar und nicht GUARD/NOACCESS.
            let slice = unsafe { core::slice::from_raw_parts(start as *const u8, (j - i) * PAGE) };
            for (slot, needle) in hits.iter_mut().zip(needles) {
                let found = count(slice, needle);
                if start >= stack.0 && start < stack.1 {
                    slot.stack += found;
                } else if flags[i] {
                    slot.locked += found;
                } else {
                    slot.open += found;
                    if found > 0 {
                        slot.places.push(format!("{start:#x} x{found}"));
                    }
                }
            }
            i = j;
        }
        done += n;
    }
}
