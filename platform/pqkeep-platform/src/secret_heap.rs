//! DE: Gesperrter Heap-Bereich für sensible Aufrufe (#384). Innerhalb von [`scope`] bedient [`SecretAlloc`] alle Zuweisungen
//! des Threads aus einem eigenen, gegen Auslagerung gesperrten Bereich (Linux: nicht in Speicherabzügen, im Kindprozess
//! leer) und überschreibt alles Benutzte danach vollständig. Der Bereich wird je Aufruf angelegt und wieder freigegeben.
//! Grenzen: Der Allokator muss vom Programm per `#[global_allocator]` gesetzt werden (die Bibliothek tut das nie; ohne ihn
//! liefert [`scope`] [`SecretHeapError::NotInstalled`]). Ist der Bereich voll, liefert der Allokator null: infallible
//! Zuweisungen brechen den Prozess ab, fallible (`try_reserve`) melden den Fehler. Lebt nach dem Aufruf noch eine Zuweisung
//! aus dem Bereich (Zwischenspeicher, `Box::leak`, anderer Thread), bricht der Prozess ab, ohne den Bereich zu berühren.
//! Ein Panic in `f` wird nur bei Unwinding weitergereicht (`panic = "abort"` beendet den Prozess vorher). Andere Threads
//! (etwa Argon2 mit `parallel`) und `async` (Tasks wechseln Threads) sind nicht abgedeckt; der Thread-Pool von `rayon` muss
//! vor dem ersten Aufruf laufen, sonst bleibt seine Anlage im Bereich lebendig und der Prozess bricht ab. Die eigenen
//! `SecretBytes` sperren Seiten selbst (Register mit eigenen Knoten, Entsperren beim Freigeben) und gehören nicht in
//! einen Bereich; er ist für Aufrufe von Anbietern gedacht, deren Zwischenspeicher sonst im normalen Heap blieben.
//! Vergrößert ein anderer Thread eine Zuweisung aus dem Bereich, schlägt das fehl (null, nichts wird in den normalen Heap
//! kopiert; infallible Zuweisungen brechen ab). Windows: Speicherabzüge sind extern geregelt, der Bereich ist davon nicht ausgenommen (`harden_process()` setzt
//! WER `NOHEAP`); ein Abbruch überschreibt ihn nicht. Der Arbeitssatz wird je Aufruf angehoben und nicht zurückgesetzt; verschachtelte Geheimstack-/Heap-Bereiche
//! großer Summe können am Sperrlimit scheitern (Fehler, kein Lauf ohne Sperre). Freigegebene Blöcke bis 1 MiB werden
//! genullt und nach Größenklassen wiederverwendet (nur vom Thread des Bereichs), so bleiben Streaming-Leser begrenzt.
//! EN: Locked heap scope for sensitive calls (#384). Inside [`scope`], [`SecretAlloc`] serves every allocation of the thread
//! from its own region locked against swapping (Linux: excluded from dumps, empty in a forked child) and overwrites
//! everything used completely afterwards. The region is created per call and released again.
//! Limits: the program must install the allocator via `#[global_allocator]` (the library never does; without it
//! [`scope`] returns [`SecretHeapError::NotInstalled`]). When the region is full the allocator returns null: infallible
//! allocations abort the process, fallible ones (`try_reserve`) report the error. If an allocation from the region is
//! still alive after the call (caches, `Box::leak`, another thread), the process aborts without touching the region.
//! A panic in `f` is re-raised only with unwinding (`panic = "abort"` ends the process first). Other threads (e.g. Argon2
//! with `parallel`) and `async` (tasks switch threads) are not covered; the `rayon` thread pool must be running before
//! the first call, or its setup stays alive in the region and the process aborts. PQKeep's own `SecretBytes` lock pages
//! themselves (registry with its own nodes, unlock on release) and do not belong in a region; it is meant for provider
//! calls whose temporaries would otherwise stay in the normal heap.
//! If another thread grows an allocation from the region, that fails (null, nothing is copied into the normal heap;
//! infallible allocations abort). Freed blocks up to 1 MiB are wiped and reused by size class (only by the region's
//! thread), so streaming readers stay bounded. Windows: dump policies are managed externally, the region is not excluded from them (`harden_process()` sets WER `NOHEAP`); an abort does not wipe it.
//! The working set is raised per call and not restored; nested secret stack/heap regions of large total size
//! can fail at the lock limit (an error, never a run without lock).

use crate::secret_stack::wipe;
use std::cell::Cell;
use std::fmt;
use std::hint::black_box;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::ptr;

mod alloc;
#[cfg(target_os = "linux")]
#[path = "secret_heap_linux.rs"]
mod imp;
mod plain;
mod registry;
mod reuse;

pub use alloc::SecretAlloc;
use alloc::{Active, active, set_active};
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
    /// DE: Argon2id mit `memory_kib` (ein Block dieser Größe plus Reserve, bei Überlauf gesättigt und dann von `scope` als `Size` abgelehnt); Thread-Pool vorher starten.
    /// EN: Argon2id with `memory_kib` (one block of that size plus margin, saturating on overflow and then refused by `scope` as `Size`); start the thread pool beforehand.
    #[must_use]
    pub const fn kdf_kib(memory_kib: usize) -> usize {
        memory_kib.saturating_add(64)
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
    /// DE: `SecretAlloc` ist nicht als globaler Allokator gesetzt. EN: `SecretAlloc` is not the global allocator.
    NotInstalled,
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
            Self::NotInstalled => f.write_str("SecretAlloc is not the global allocator"),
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
    /// DE: Nach dem Überschreiben waren alle benutzten Bytes Null (der Rest wurde nie beschrieben).
    /// EN: All used bytes were zero after wiping (the rest was never written).
    pub clean: bool,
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

/// DE: Stellt `bypass` bei jedem Verlassen (auch bei Panic) zurück. EN: Restores `bypass` on every exit (also on panic).
struct Outside<'a>(&'a Active, bool);

impl Drop for Outside<'_> {
    fn drop(&mut self) {
        self.0.bypass.set(self.1);
    }
}

/// DE: Führt `f` aus, wobei Zuweisungen dieses Threads ans System gehen, auch innerhalb eines Bereichs. Für Puffer, die
/// sich selbst sperren und überschreiben (`SecretBytes` und Verwandte): Sie bleiben außerhalb, nur die Zwischenspeicher
/// des Anbieters landen im Bereich. Außerhalb eines Bereichs ruft es nur `f` auf. Ein im Aufruf zugewiesener Block darf den
/// Bereich überleben; ein Block aus dem Bereich kann dort nicht vergrößert werden (null).
/// EN: Runs `f` with allocations of this thread going to the system, also inside a region. For buffers that lock and
/// overwrite themselves (`SecretBytes` and relatives): they stay outside, only the provider's temporaries land in the
/// region. Outside a region it just calls `f`. A block allocated in the call may outlive the region; a block from the
/// region cannot be grown there (null).
pub fn outside<R>(f: impl FnOnce() -> R) -> R {
    let current = active();
    if current.is_null() {
        return f();
    }
    // SAFETY: `ACTIVE` zeigt nur während `run` auf ein lebendes `Active` dieses Threads.
    let region = unsafe { &*current };
    let _restore = Outside(region, region.bypass.replace(true));
    f()
}

/// DE: Meldet und bricht ab, ohne zu blockieren und ohne den Bereich zu berühren. EN: Reports and aborts without blocking
/// and without touching the region.
fn abort_with(message: &[u8]) -> ! {
    imp::report(message);
    std::process::abort();
}

/// DE: Prüft mit einer Probe-Zuweisung, ob `SecretAlloc` der globale Allokator ist; setzt den Bereich danach zurück.
/// EN: Checks with a probe allocation that `SecretAlloc` is the global allocator; resets the region afterwards.
fn installed(region: &Active) -> bool {
    drop(black_box(Box::new(0u8)));
    let seen = region.allocations.get() > 0;
    region.used.set(0);
    region.allocations.set(0);
    // DE: Auch der Probe-Block liegt in einer Freiliste; der Stapel beginnt neu, also Listen leeren.
    // EN: The probe block sits on a free list too; the stack starts over, so empty the lists.
    region.free.iter().for_each(|head| head.set(0));
    seen
}

/// DE: Führt `f` aus; die Nutzlast eines Panics wird im Bereich verworfen, ein Panic dabei beendet den Prozess.
/// EN: Runs `f`; a panic payload is dropped inside the region, a panic while doing so aborts the process.
fn call<R>(f: impl FnOnce() -> R) -> Option<R> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(value) => Some(value),
        Err(payload) => {
            // DE: Ergebnis bis zum Abbruch behalten: auch ein zweites Nutzlast-Drop kann panicken.
            // EN: Keep the result until the abort: dropping a second payload can panic as well.
            let result = catch_unwind(AssertUnwindSafe(|| drop(payload)));
            if result.is_err() {
                abort_with(b"pqkeep secret heap: panic payload destructor panicked, aborting\n");
            }
            None
        }
    }
}

/// DE: Beendet den Bereich: lebt noch etwas, Abbruch ohne Zugriff; sonst überschreiben und austragen.
/// EN: Ends the region: if anything is alive, abort without access; otherwise wipe and unregister.
fn release(region: &Active, arena: &imp::Arena, len: usize) -> Probe {
    if registry::live(region.slot) != 0 {
        abort_with(b"pqkeep secret heap: allocation still alive after the scope, aborting\n");
    }
    let used = region.used.get();
    // SAFETY: Der Bereich gehört uns, `used` liegt darin und ist nach Aufrunden ein Vielfaches von 8, nichts lebt mehr
    // (`live == 0`, mit Acquire gelesen) und kein Aufruf läuft mehr in ihm.
    unsafe { wipe(arena.base(), used.div_ceil(8) * 8) };
    let probe = Probe {
        allocations: region.allocations.get(),
        high_water: used,
        arena_kib: len / 1024,
        clean: arena.is_zero(used),
    };
    registry::unregister(region.slot);
    probe
}

fn run<R: Plain>(size_kib: usize, f: impl FnOnce() -> R) -> Result<(R, Probe), SecretHeapError> {
    if !active().is_null() {
        return Err(SecretHeapError::Nested);
    }
    let len = size_bytes(size_kib, imp::page_size()?)?;
    let arena = imp::Arena::new(len)?;
    let base = arena.base() as usize;
    let slot = registry::register(base, len).ok_or(SecretHeapError::Busy)?;
    let region = Active {
        slot,
        base,
        len,
        used: Cell::new(0),
        allocations: Cell::new(0),
        bypass: Cell::new(false),
        free: reuse::empty(),
    };
    // DE: `ACTIVE` zeigt nur bis zum Zurücksetzen unten auf `region`. EN: `ACTIVE` points to `region` only until reset below.
    set_active(&raw const region);
    if !installed(&region) {
        set_active(ptr::null());
        registry::unregister(slot);
        return Err(SecretHeapError::NotInstalled);
    }
    let outcome = call(f);
    set_active(ptr::null());
    let probe = release(&region, &arena, len);
    drop(arena);
    match outcome {
        Some(value) => Ok((value, probe)),
        None => resume_unwind(Box::new("panic inside secret heap scope")),
    }
}

#[cfg(test)]
#[path = "secret_heap_tests.rs"]
pub(crate) mod tests;
