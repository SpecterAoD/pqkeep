//! DE: Sensible Aufrufe auf einem eigenen, gesperrten Stack ausführen und ihn danach vollständig überschreiben (#383).
//! Der Stack hat eine Guard-Page (ein Überlauf beendet den Prozess abrupt, nicht still), ist gegen Auslagerung gesperrt und aus
//! Speicherabzügen ausgenommen. Linux: `mmap` mit `psm::on_stack`; Windows: Fiber (dort gibt es `on_stack` nicht).
//! Ein Panic im Aufruf wird auf dem fremden Stack abgefangen und nach dem Zurückwechseln weitergereicht.
//! Danach werden die Vektorregister gelöscht (#384); Heap-Speicher des Aufrufs liegt weiter im normalen Heap.
//! EN: Run sensitive calls on their own locked stack and overwrite it completely afterwards (#383). The stack has a
//! guard page (an overflow ends the process abruptly, not silently), is locked against swapping and excluded from dumps. Linux:
//! `mmap` with `psm::on_stack`; Windows: fiber (there is no `on_stack` there). A panic in the call is caught on the
//! foreign stack and re-raised after switching back. Afterwards the vector registers are cleared (#384); heap memory used by the
//! call stays in the normal heap.

use std::fmt;
use std::io;

#[cfg(target_os = "linux")]
#[path = "secret_stack_linux.rs"]
mod imp;
#[cfg(windows)]
#[path = "secret_stack_windows.rs"]
mod imp;
#[cfg(all(windows, feature = "secret-heap"))]
pub(crate) use imp::raise_working_set;

/// DE: Kleinste und größte zulässige Stackgröße in KiB. EN: Smallest and largest permitted stack size in KiB.
pub const MIN_KIB: usize = 16;
/// DE: Größte zulässige Stackgröße in KiB. EN: Largest permitted stack size in KiB.
pub const MAX_KIB: usize = 8 * 1024;

/// DE: Empfohlene Größen aus gemessener Tiefe mit Reserve. EN: Recommended sizes from measured depth with margin.
pub mod sizes {
    /// DE: AES-256-GCM und SHA3 (gemessen ca. 3 KiB). EN: AES-256-GCM and SHA3 (measured about 3 KiB).
    pub const AEAD_KIB: usize = 64;
    /// DE: Argon2id (gemessen ca. 8 KiB). EN: Argon2id (measured about 8 KiB).
    pub const KDF_KIB: usize = 64;
    /// DE: ML-KEM-1024 (gemessen ca. 52 KiB). EN: ML-KEM-1024 (measured about 52 KiB).
    pub const KEM_KIB: usize = 128;
    /// DE: ML-DSA-87 (gemessen ca. 204 KiB). EN: ML-DSA-87 (measured about 204 KiB).
    pub const DSA_KIB: usize = 512;
}

/// DE: Fehler beim Bereitstellen des Geheimstacks; der Aufruf wurde dann nicht ausgeführt.
/// EN: Failure to provide the secret stack; the call was not executed then.
#[derive(Debug)]
pub enum SecretStackError {
    /// DE: Größe außerhalb von [`MIN_KIB`]..=[`MAX_KIB`]. EN: Size outside [`MIN_KIB`]..=[`MAX_KIB`].
    Size,
    /// DE: Speicher konnte nicht bereitgestellt werden. EN: Memory could not be provided.
    Map(io::Error),
    /// DE: Speicher konnte nicht gesperrt werden (kein Lauf ohne Sperre). EN: Memory could not be locked (no run unlocked).
    Lock(io::Error),
    /// DE: Auf diesem Thread nicht möglich (Windows: der Thread ist schon ein Fiber).
    /// EN: Not possible on this thread (Windows: the thread already is a fiber).
    Unsupported,
}

impl fmt::Display for SecretStackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Size => f.write_str("secret stack size out of range"),
            Self::Map(e) => write!(f, "secret stack memory unavailable: {e}"),
            Self::Lock(e) => write!(f, "secret stack could not be locked: {e}"),
            Self::Unsupported => f.write_str("secret stack unsupported on this thread"),
        }
    }
}

impl std::error::Error for SecretStackError {}

/// DE: Messwerte eines Laufs (nur für Tests): benutzte Tiefe, vollständig überschrieben, neuer Stack angelegt.
/// EN: Measurements of a run (tests only): depth used, completely overwritten, fresh stack created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Probe {
    /// DE: Benutzte Stacktiefe in Bytes (mit Muster gemessen). EN: Stack depth used in bytes (measured with a pattern).
    pub high_water: usize,
    /// DE: Nach dem Überschreiben war der ganze Stack Null. EN: The whole stack was zero after wiping.
    pub clean: bool,
    /// DE: Stackgröße in KiB. EN: Stack size in KiB.
    pub stack_kib: usize,
    /// DE: Für diesen Lauf wurde ein neuer Stack angelegt (sonst aus dem Pool). EN: A fresh stack was created.
    pub fresh: bool,
}

/// DE: Prüft die Größe und liefert Bytes (auf Seiten gerundet). EN: Checks the size and returns bytes (page rounded).
pub(crate) fn size_bytes(size_kib: usize, page: usize) -> Result<usize, SecretStackError> {
    if !(MIN_KIB..=MAX_KIB).contains(&size_kib) {
        return Err(SecretStackError::Size);
    }
    Ok((size_kib * 1024).div_ceil(page) * page)
}

/// DE: Überschreibt den Bereich vollständig (flüchtig, wird nicht wegoptimiert).
/// EN: Overwrites the range completely (volatile, not optimised away).
///
/// # Safety
/// DE/EN: `start..start + len` must be writable memory owned by the caller; `start` is 8-byte aligned and `len` a
/// multiple of 8.
pub(crate) unsafe fn wipe(start: *mut u8, len: usize) {
    // DE: Die Vorbedingung garantiert 8-Byte-Ausrichtung. EN: The precondition guarantees 8-byte alignment.
    #[allow(clippy::cast_ptr_alignment)]
    let words = start.cast::<u64>();
    for i in 0..len / 8 {
        // SAFETY: Nach der Vorbedingung liegt Wort `i` im beschreibbaren, ausgerichteten Bereich.
        unsafe { core::ptr::write_volatile(words.add(i), 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// DE: Löscht beim Verlassen (auch bei Panic) die Vektorregister (#384). EN: Clears the vector registers on exit (also on panic).
struct ClearRegisters;

impl Drop for ClearRegisters {
    fn drop(&mut self) {
        crate::clear_regs::clear_vector_registers();
    }
}

/// DE: Führt `f` auf dem Geheimstack aus; `size_kib` siehe [`sizes`]. Ein Panic in `f` wird weitergereicht.
/// EN: Runs `f` on the secret stack; for `size_kib` see [`sizes`]. A panic in `f` is re-raised.
///
/// # Errors
/// DE/EN: [`SecretStackError`], without running `f`.
pub fn run<R>(size_kib: usize, f: impl FnOnce() -> R) -> Result<R, SecretStackError> {
    let _regs = ClearRegisters;
    imp::run(size_kib, f, false).map(|(value, _)| value)
}

/// DE: Wie [`run`], liefert zusätzlich Messwerte (nur für Tests; füllt den Stack vorher mit einem Muster).
/// EN: Like [`run`] plus measurements (tests only; pre-fills the stack with a pattern).
///
/// # Errors
/// DE/EN: [`SecretStackError`], without running `f`.
pub fn run_probed<R>(
    size_kib: usize,
    f: impl FnOnce() -> R,
) -> Result<(R, Probe), SecretStackError> {
    let _regs = ClearRegisters;
    imp::run(size_kib, f, true).and_then(|(value, probe)| {
        probe
            .map(|p| (value, p))
            .ok_or(SecretStackError::Unsupported)
    })
}

#[cfg(test)]
#[path = "secret_stack_tests.rs"]
mod tests;
