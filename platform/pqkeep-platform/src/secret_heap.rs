//! DE: Gesperrter Heap-Bereich für sensible Aufrufe (#384). Innerhalb von [`scope`] bedient [`SecretAlloc`] alle Zuweisungen
//! des Threads aus einem eigenen, gegen Auslagerung gesperrten Bereich (nicht in Speicherabzügen, im Kindprozess leer) und
//! überschreibt ihn danach vollständig. Der Bereich wird je Aufruf angelegt und wieder freigegeben.
//! Grenzen: Der Allokator muss vom Programm per `#[global_allocator]` gesetzt werden (die Bibliothek tut das nie). Ist der
//! Bereich voll, liefert er null und der Prozess bricht ab. Lebt nach dem Aufruf noch eine Zuweisung aus dem Bereich
//! (Zwischenspeicher, `Box::leak`), bricht der Prozess ab, statt hängende Zeiger zu hinterlassen. Andere Threads (etwa
//! Argon2 mit `parallel`) und `async` (Tasks wechseln Threads) sind nicht abgedeckt; der Thread-Pool von `rayon` muss vor
//! dem ersten Aufruf laufen, sonst bleibt seine Anlage im Bereich lebendig und der Prozess bricht ab. Die eigenen
//! `SecretBytes` sperren Seiten selbst (Register mit eigenen Knoten, Entsperren beim Freigeben) und gehören nicht in
//! einen Bereich; er ist für Aufrufe von Anbietern gedacht, deren Zwischenspeicher sonst im normalen Heap blieben.
//! EN: Locked heap scope for sensitive calls (#384). Inside [`scope`], [`SecretAlloc`] serves every allocation of the thread
//! from its own region locked against swapping (excluded from dumps, empty in a forked child) and overwrites it completely
//! afterwards. The region is created per call and released again.
//! Limits: the program must install the allocator via `#[global_allocator]` (the library never does). When the region is
//! full it returns null and the process aborts. If an allocation from the region is still alive after the call (caches,
//! `Box::leak`), the process aborts instead of leaving dangling pointers. Other threads (e.g. Argon2 with `parallel`) and
//! `async` (tasks switch threads) are not covered; the `rayon` thread pool must be running before the first call, or its
//! setup stays alive in the region and the process aborts. PQKeep's own `SecretBytes` lock pages themselves (registry with
//! its own nodes, unlock on release) and do not belong in a region; it is meant for provider calls whose temporaries
//! would otherwise stay in the normal heap.

use crate::secret_stack::wipe;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::fmt;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(target_os = "linux")]
#[path = "secret_heap_linux.rs"]
mod imp;
#[cfg(windows)]
#[path = "secret_heap_windows.rs"]
mod imp;
mod plain;
pub use plain::Plain;

/// DE: Kleinste zulässige Größe in KiB. EN: Smallest permitted size in KiB.
pub const MIN_KIB: usize = 64;
/// DE: Größte zulässige Größe in KiB. EN: Largest permitted size in KiB.
pub const MAX_KIB: usize = 512 * 1024;

/// DE: Empfohlene Größen aus gemessenem Bedarf mit Reserve (ohne die `SecretBytes`-Hüllen von `PQKeep`, siehe Moduldoku).
/// EN: Recommended sizes from measured demand with margin (without the `SecretBytes` wrappers of `PQKeep`, see module docs).
pub mod sizes {
    /// DE: AES-256-GCM (gemessen ca. 8 KiB). EN: AES-256-GCM (measured about 8 KiB).
    pub const AEAD_KIB: usize = 64;
    /// DE: ML-DSA-87 (gemessen ca. 183 KiB in 22 Zuweisungen). EN: ML-DSA-87 (measured about 183 KiB in 22 allocations).
    pub const DSA_KIB: usize = 512;
    /// DE: Argon2id mit `memory_kib` (ein Block dieser Größe plus Reserve); Thread-Pool vorher starten.
    /// EN: Argon2id with `memory_kib` (one block of that size plus margin); start the thread pool beforehand.
    #[must_use]
    pub const fn kdf_kib(memory_kib: usize) -> usize {
        memory_kib + 64
    }
}

/// DE: Fehler beim Bereitstellen des Bereichs; der Aufruf wurde dann nicht ausgeführt.
/// EN: Failure to provide the region; the call was not executed then.
#[derive(Debug)]
pub enum SecretHeapError {
    /// DE: Größe außerhalb von [`MIN_KIB`]..=[`MAX_KIB`]. EN: Size outside [`MIN_KIB`]..=[`MAX_KIB`].
    Size,
    /// DE: Dieser Thread hat schon einen Bereich. EN: This thread already has a region.
    Nested,
    /// DE: Zu viele gleichzeitige Bereiche im Prozess. EN: Too many concurrent regions in the process.
    Busy,
    /// DE: Speicher konnte nicht bereitgestellt werden. EN: Memory could not be provided.
    Map(io::Error),
    /// DE: Speicher konnte nicht gesperrt werden (kein Lauf ohne Sperre). EN: Memory could not be locked (no run unlocked).
    Lock(io::Error),
}

impl fmt::Display for SecretHeapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Size => f.write_str("secret heap size out of range"),
            Self::Nested => f.write_str("secret heap scope already active on this thread"),
            Self::Busy => f.write_str("too many concurrent secret heap scopes"),
            Self::Map(e) => write!(f, "secret heap memory unavailable: {e}"),
            Self::Lock(e) => write!(f, "secret heap could not be locked: {e}"),
        }
    }
}

impl std::error::Error for SecretHeapError {}

/// DE: Messwerte eines Laufs (nur für Tests). EN: Measurements of a run (tests only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Probe {
    /// DE: Zahl der Zuweisungen aus dem Bereich. EN: Number of allocations from the region.
    pub allocations: usize,
    /// DE: Belegte Bytes (inklusive Ausrichtung). EN: Bytes used (including alignment).
    pub high_water: usize,
    /// DE: Größe des Bereichs in KiB. EN: Region size in KiB.
    pub arena_kib: usize,
    /// DE: Nach dem Überschreiben war der ganze Bereich Null. EN: The whole region was zero after wiping.
    pub clean: bool,
}

const SLOTS: usize = 64;

struct Slot {
    base: AtomicUsize,
    len: AtomicUsize,
    live: AtomicUsize,
}

/// DE: Alle Bereiche des Prozesses, damit `dealloc` Zeiger aus jedem Thread erkennt. EN: All regions of the process, so
/// `dealloc` recognises pointers from any thread.
static REGISTRY: [Slot; SLOTS] = [const {
    Slot {
        base: AtomicUsize::new(0),
        len: AtomicUsize::new(0),
        live: AtomicUsize::new(0),
    }
}; SLOTS];
static ACTIVE_REGIONS: AtomicUsize = AtomicUsize::new(0);

fn register(base: usize, len: usize) -> Option<usize> {
    for (i, slot) in REGISTRY.iter().enumerate() {
        if slot
            .len
            .compare_exchange(0, len, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            slot.live.store(0, Ordering::Relaxed);
            slot.base.store(base, Ordering::Release);
            ACTIVE_REGIONS.fetch_add(1, Ordering::Relaxed);
            return Some(i);
        }
    }
    None
}

fn unregister(index: usize) {
    let slot = &REGISTRY[index];
    slot.base.store(0, Ordering::Release);
    slot.len.store(0, Ordering::Release);
    ACTIVE_REGIONS.fetch_sub(1, Ordering::Relaxed);
}

fn lookup(address: usize) -> Option<usize> {
    REGISTRY.iter().position(|slot| {
        let base = slot.base.load(Ordering::Acquire);
        base != 0 && address.wrapping_sub(base) < slot.len.load(Ordering::Acquire)
    })
}

struct Active {
    slot: usize,
    base: usize,
    len: usize,
    used: Cell<usize>,
    allocations: Cell<usize>,
}

std::thread_local! {
    static ACTIVE: Cell<*const Active> = const { Cell::new(ptr::null()) };
}

fn active() -> *const Active {
    ACTIVE.try_with(Cell::get).unwrap_or(ptr::null())
}

/// DE: Globaler Allokator: im Bereich des Threads aus dem gesperrten Bereich, sonst aus dem System. Nur per
/// `#[global_allocator] static A: SecretAlloc = SecretAlloc;` in einem Programm oder Test setzen.
/// EN: Global allocator: from the locked region while the thread has one, otherwise from the system. Install only via
/// `#[global_allocator] static A: SecretAlloc = SecretAlloc;` in a program or test.
pub struct SecretAlloc;

// SAFETY: Zuweisungen im Bereich sind ausgerichtet, überlappen nicht und bleiben bis zum Ende des Aufrufs gültig
// (Freigabe im Bereich ist ein Zähler, Speicher wird erst danach überschrieben); alles andere geht an `System`.
unsafe impl GlobalAlloc for SecretAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let current = active();
        if current.is_null() {
            // SAFETY: Vorbedingungen von `GlobalAlloc::alloc` gelten unverändert.
            return unsafe { System.alloc(layout) };
        }
        // SAFETY: `ACTIVE` zeigt nur während `run` auf ein lebendes `Active` dieses Threads.
        let region = unsafe { &*current };
        let start = region
            .used
            .get()
            .checked_add(layout.align() - 1)
            .map(|v| v & !(layout.align() - 1));
        let end = start.and_then(|s| s.checked_add(layout.size()));
        match (start, end) {
            // DE: Der Bereich ist seitenausgerichtet; größere Ausrichtung wird abgelehnt. EN: Region is page aligned.
            (Some(start), Some(end)) if end <= region.len && layout.align() <= imp::MIN_PAGE => {
                region.used.set(end);
                region.allocations.set(region.allocations.get() + 1);
                REGISTRY[region.slot].live.fetch_add(1, Ordering::Relaxed);
                (region.base + start) as *mut u8
            }
            _ => ptr::null_mut(),
        }
    }

    unsafe fn dealloc(&self, address: *mut u8, layout: Layout) {
        if ACTIVE_REGIONS.load(Ordering::Relaxed) != 0
            && let Some(slot) = lookup(address as usize)
        {
            REGISTRY[slot].live.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        // SAFETY: Zeiger und Layout stammen nach der Vorbedingung von `alloc`, und nicht aus dem Bereich.
        unsafe { System.dealloc(address, layout) };
    }
}

/// DE: Prüft die Größe und liefert Bytes (auf Seiten gerundet). EN: Checks the size and returns bytes (page rounded).
fn size_bytes(size_kib: usize, page: usize) -> Result<usize, SecretHeapError> {
    if !(MIN_KIB..=MAX_KIB).contains(&size_kib) {
        return Err(SecretHeapError::Size);
    }
    Ok((size_kib * 1024).div_ceil(page) * page)
}

/// DE: Führt `f` mit gesperrtem Heap-Bereich aus; der Rückgabewert darf keine Zeiger enthalten ([`Plain`]). Ein Panic in
/// `f` wird mit fester Meldung weitergereicht (die Nutzlast wird im Bereich verworfen).
/// EN: Runs `f` with a locked heap region; the return value must contain no pointers ([`Plain`]). A panic in `f` is
/// re-raised with a fixed message (the payload is dropped inside the region).
///
/// # Errors
/// DE/EN: [`SecretHeapError`], without running `f`.
pub fn scope<R: Plain>(size_kib: usize, f: impl FnOnce() -> R) -> Result<R, SecretHeapError> {
    run(size_kib, f).map(|(value, _)| value)
}

/// DE: Wie [`scope`] plus Messwerte (nur für Tests). EN: Like [`scope`] plus measurements (tests only).
///
/// # Errors
/// DE/EN: [`SecretHeapError`], without running `f`.
pub fn scope_probed<R: Plain>(
    size_kib: usize,
    f: impl FnOnce() -> R,
) -> Result<(R, Probe), SecretHeapError> {
    run(size_kib, f)
}

fn run<R: Plain>(size_kib: usize, f: impl FnOnce() -> R) -> Result<(R, Probe), SecretHeapError> {
    if !active().is_null() {
        return Err(SecretHeapError::Nested);
    }
    let len = size_bytes(size_kib, imp::page_size())?;
    let arena = imp::Arena::new(len)?;
    let base = arena.base() as usize;
    let slot = register(base, len).ok_or(SecretHeapError::Busy)?;
    let region = Active {
        slot,
        base,
        len,
        used: Cell::new(0),
        allocations: Cell::new(0),
    };
    // DE: `ACTIVE` zeigt nur bis zum Zurücksetzen unten auf `region`. EN: `ACTIVE` points to `region` only until reset below.
    ACTIVE.with(|a| a.set(&raw const region));
    let outcome = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(value) => Some(value),
        Err(payload) => {
            drop(payload); // DE: Nutzlast liegt im Bereich / the payload lives in the region
            None
        }
    };
    ACTIVE.with(|a| a.set(ptr::null()));
    let used = region.used.get();
    // SAFETY: Der Bereich gehört uns, `used` liegt darin, ist durch Ausrichtung ein Vielfaches von 8 nach Aufrunden und
    // kein Aufruf läuft mehr in ihm.
    unsafe { wipe(arena.base(), used.div_ceil(8) * 8) };
    let clean = arena.is_zero(used);
    let live = REGISTRY[slot].live.load(Ordering::Acquire);
    if live != 0 {
        // DE: Hängende Zeiger wären schlimmer als ein Abbruch. EN: Dangling pointers would be worse than aborting.
        let _ = io::Write::write_all(
            &mut io::stderr(),
            b"pqkeep secret heap: allocation still alive after the scope, aborting\n",
        );
        std::process::abort();
    }
    unregister(slot);
    let probe = Probe {
        allocations: region.allocations.get(),
        high_water: used,
        arena_kib: len / 1024,
        clean,
    };
    drop(arena);
    match outcome {
        Some(value) => Ok((value, probe)),
        None => resume_unwind(Box::new("panic inside secret heap scope")),
    }
}

#[cfg(test)]
#[path = "secret_heap_tests.rs"]
mod tests;
