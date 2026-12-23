//! DE: Ein Eintrittspunkt für sensible Aufrufe (#386, Schritt 2): Geheimstack ([`crate::secret_stack`]), gesperrter
//! Heap-Bereich ([`crate::secret_heap`]) und Löschen der Vektorregister in einem Aufruf. Die Größen kommen aus den
//! `sizes`-Tabellen beider Module. Der Heap-Bereich liegt innen: Der Stack-Pool legt eigene Blöcke an, die den Bereich
//! überleben würden. Der Rückgabewert muss zeigerfrei sein ([`Plain`]). Das Programm setzt [`SecretAlloc`](crate::secret_heap::SecretAlloc) selbst als
//! globalen Allokator; ohne ihn läuft nichts (`NotInstalled`).
//! EN: One entry point for sensitive calls (#386, step 2): secret stack ([`crate::secret_stack`]), locked heap region
//! ([`crate::secret_heap`]) and vector register clearing in one call. Sizes come from the `sizes` tables of both modules.
//! The heap region is the inner layer: the stack pool allocates its own blocks, which would outlive the region. The return
//! value must be pointer-free ([`Plain`]). The program installs [`SecretAlloc`](crate::secret_heap::SecretAlloc) itself as the global allocator; without it
//! nothing runs (`NotInstalled`).

use crate::secret_heap::{self, Plain, SecretHeapError};
use crate::secret_stack::{self, SecretStackError};
use std::fmt;

/// DE: Art des Aufrufs; bestimmt die Größen von Stack und Heap-Bereich. EN: Kind of call; selects stack and heap sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// DE: AES-256-GCM und SHA3. EN: AES-256-GCM and SHA3.
    Aead,
    /// DE: Argon2id mit `memory_kib` (Thread-Pool vorher starten). EN: Argon2id with `memory_kib` (start the thread pool first).
    Kdf {
        /// DE: Speicherkosten des Argon2id-Laufs in KiB. EN: Memory cost of the Argon2id run in KiB.
        memory_kib: usize,
    },
    /// DE: ML-KEM-1024 (Heap-Bedarf noch nicht gemessen, nimmt den Wert von ML-DSA). EN: ML-KEM-1024 (heap demand not measured yet, uses the ML-DSA value).
    Kem,
    /// DE: ML-DSA-87. EN: ML-DSA-87.
    Dsa,
}

impl Kind {
    /// DE: Stackgröße in KiB. EN: Stack size in KiB.
    const fn stack_kib(self) -> usize {
        match self {
            Self::Aead => secret_stack::sizes::AEAD_KIB,
            Self::Kdf { .. } => secret_stack::sizes::KDF_KIB,
            Self::Kem => secret_stack::sizes::KEM_KIB,
            Self::Dsa => secret_stack::sizes::DSA_KIB,
        }
    }

    /// DE: Größe des Heap-Bereichs in KiB. EN: Heap region size in KiB.
    const fn heap_kib(self) -> usize {
        match self {
            Self::Aead => secret_heap::sizes::AEAD_KIB,
            Self::Kdf { memory_kib } => secret_heap::sizes::kdf_kib(memory_kib),
            Self::Kem | Self::Dsa => secret_heap::sizes::DSA_KIB,
        }
    }
}

/// DE: Fehler beim Bereitstellen; `f` wurde dann nicht ausgeführt. EN: Setup failure; `f` was not run then.
#[derive(Debug)]
pub enum HardenedError {
    /// DE: Geheimstack nicht verfügbar. EN: Secret stack unavailable.
    Stack(SecretStackError),
    /// DE: Heap-Bereich nicht verfügbar (auch `NotInstalled`). EN: Heap region unavailable (also `NotInstalled`).
    Heap(SecretHeapError),
}

impl fmt::Display for HardenedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stack(e) => e.fmt(f),
            Self::Heap(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for HardenedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Stack(e) => Some(e),
            Self::Heap(e) => Some(e),
        }
    }
}

/// DE: Führt `f` auf dem Geheimstack mit gesperrtem Heap-Bereich aus und löscht danach Stack, Bereich und Vektorregister.
/// Ein Panic in `f` wird mit fester Meldung weitergereicht. Puffer, die sich selbst sperren, gehören in
/// [`secret_heap::outside`].
/// EN: Runs `f` on the secret stack with a locked heap region and wipes stack, region and vector registers afterwards. A
/// panic in `f` is re-raised with a fixed message. Buffers that lock themselves belong in [`secret_heap::outside`].
///
/// # Errors
/// DE/EN: [`HardenedError`], without running `f`.
pub fn run<R: Plain>(kind: Kind, f: impl FnOnce() -> R) -> Result<R, HardenedError> {
    let inner = secret_stack::run(kind.stack_kib(), || secret_heap::scope(kind.heap_kib(), f))
        .map_err(HardenedError::Stack)?;
    inner.map_err(HardenedError::Heap)
}

#[cfg(test)]
#[path = "hardened_tests.rs"]
mod tests;
