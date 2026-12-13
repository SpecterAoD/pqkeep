//! DE: Prozessweites Sperrkontingent unter Windows (#456). `VirtualLock` kann höchstens so viele Seiten sperren, wie der
//! Mindest-Arbeitssatz erlaubt. Jede Sperre reserviert ihren Bedarf vor `VirtualLock` und gibt ihn erst nach
//! `VirtualUnlock` zurück. Reservieren erhöht das aktuelle Minimum um den Bedarf, Zurückgeben senkt es um denselben
//! Betrag; so zählen gleichzeitige Sperren zusammen, und Anhebungen anderer Stellen (z. B. `region`) bleiben erhalten.
//! Lesen, Rechnen und Setzen geschehen unter einer Sperre, damit gleichzeitige Aufrufe sich nicht überschreiben.
//! EN: Process-wide lock quota on Windows (#456). `VirtualLock` can lock at most as many pages as the minimum working set
//! allows. Every lock reserves its need before `VirtualLock` and returns it only after `VirtualUnlock`. Reserving raises
//! the current minimum by the need, returning lowers it by the same amount; concurrent locks therefore add up, and
//! raises made elsewhere (e.g. `region`) are kept. Reading, computing and setting happen under a lock so that concurrent
//! calls do not overwrite each other.

use std::io;
use std::sync::{Mutex, MutexGuard, PoisonError};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessWorkingSetSize, SetProcessWorkingSetSize,
};

/// DE: Reserve für nicht gesperrte Seiten und Verwaltungsaufwand. EN: Margin for unlocked pages and bookkeeping.
const MARGIN: usize = 1 << 20;

/// DE: Summe aller aktiven Reservierungen in Bytes. EN: Sum of all active reservations in bytes.
static RESERVED: Mutex<usize> = Mutex::new(0);

/// DE: Reservierter Teil des Sperrkontingents; erst nach dem Entsperren fallen lassen.
/// EN: Reserved share of the lock quota; drop only after unlocking.
pub(crate) struct Quota {
    bytes: usize,
}

/// DE: Reserviert `bytes` und erhöht den Mindest-Arbeitssatz um diesen Anteil. EN: Reserves `bytes` and raises the
/// minimum working set by this share.
pub(crate) fn reserve(bytes: usize) -> Result<Quota, io::Error> {
    add(bytes)?;
    Ok(Quota { bytes })
}

impl Quota {
    /// DE: Erweitert die Reservierung auf mindestens `bytes`. EN: Extends the reservation to at least `bytes`.
    pub(crate) fn grow_to(&mut self, bytes: usize) -> Result<(), io::Error> {
        if bytes > self.bytes {
            add(bytes - self.bytes)?;
            self.bytes = bytes;
        }
        Ok(())
    }
}

impl Drop for Quota {
    fn drop(&mut self) {
        give_back(self.bytes);
    }
}

/// DE: Anteil einer Reservierung am Minimum: die erste aktive bringt zusätzlich die Reserve mit.
/// EN: Share of one reservation in the minimum: the first active one also carries the margin.
pub(crate) fn share(others: usize, bytes: usize) -> Option<usize> {
    if others == 0 {
        bytes.checked_add(MARGIN)
    } else {
        Some(bytes)
    }
}

fn reserved() -> MutexGuard<'static, usize> {
    // DE: Der Zähler ändert sich nur nach erfolgreichem Setzen; ein Panic lässt ihn konsistent.
    // EN: The counter changes only after a successful set; a panic leaves it consistent.
    RESERVED.lock().unwrap_or_else(PoisonError::into_inner)
}

fn add(bytes: usize) -> Result<(), io::Error> {
    let overflow = || io::Error::other("working set overflow");
    let mut reserved = reserved();
    let total = reserved.checked_add(bytes).ok_or_else(overflow)?;
    let extra = share(*reserved, bytes).ok_or_else(overflow)?;
    let (min, max) = current()?;
    let new_min = min.checked_add(extra).ok_or_else(overflow)?;
    let new_max = new_min.checked_add(bytes).ok_or_else(overflow)?;
    set(new_min, max.max(new_max))?;
    *reserved = total;
    Ok(())
}

fn give_back(bytes: usize) {
    let mut reserved = reserved();
    *reserved = reserved.saturating_sub(bytes);
    let (Some(extra), Ok((min, max))) = (share(*reserved, bytes), current()) else {
        return;
    };
    // DE: Senken ist kein Schutzaufruf: scheitert es, bleibt nur ein höheres Minimum (schwächt nichts).
    // EN: Lowering is not a protection call: if it fails, only a higher minimum remains (weakens nothing).
    let _ = set(min.saturating_sub(extra).max(1), max);
}

fn current() -> Result<(usize, usize), io::Error> {
    let (mut min, mut max) = (0usize, 0usize);
    // SAFETY: Beide Zeiger zeigen auf gültige lokale Variablen, das Handle ist der eigene Prozess.
    if unsafe { GetProcessWorkingSetSize(GetCurrentProcess(), &raw mut min, &raw mut max) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((min, max))
}

fn set(min: usize, max: usize) -> Result<(), io::Error> {
    // SAFETY: Our own process handle; the limits were checked for overflow and `max >= min`.
    if unsafe { SetProcessWorkingSetSize(GetCurrentProcess(), min, max.max(min)) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
#[path = "working_set_windows_tests.rs"]
mod tests;
