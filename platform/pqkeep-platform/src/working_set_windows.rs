//! DE: Prozessweites Sperrkontingent unter Windows (#456). `VirtualLock` kann höchstens so viele Seiten sperren, wie der
//! Mindest-Arbeitssatz erlaubt. Ein einziges Buch führt alle Sperren des Prozesses: den dauerhaften Bedarf der
//! Seitensperren (`require`, von `pqkeep::hardening::memlock`) und die vorübergehenden Reservierungen von Geheimstack
//! und Heap-Bereich (`reserve`, gehalten bis nach `VirtualUnlock`). Das Minimum ist stets Ausgangswert + dauerhafter
//! Bedarf + Reservierungen (+ Reserve); Lesen, Rechnen und Setzen geschehen unter einer Sperre.
//! EN: Process-wide lock quota on Windows (#456). `VirtualLock` can lock at most as many pages as the minimum working set
//! allows. A single ledger tracks every lock of the process: the lasting need of page locks (`require`, from
//! `pqkeep::hardening::memlock`) and the temporary reservations of secret stack and heap region (`reserve`, held until
//! after `VirtualUnlock`). The minimum is always floor + lasting need + reservations (+ margin); reading, computing and
//! setting happen under a lock.

use std::io;
use std::sync::{Mutex, MutexGuard, PoisonError};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessWorkingSetSize, SetProcessWorkingSetSize,
};

/// DE: Reserve für nicht gesperrte Seiten bei aktiven Reservierungen. EN: Margin for unlocked pages while reserving.
const MARGIN: usize = 1 << 20;

struct Ledger {
    /// DE: Mindest-Arbeitssatz vor dem ersten Eintrag. EN: Minimum working set before the first entry.
    floor: Option<usize>,
    /// DE: Dauerhafter Bedarf der Seitensperren (nur steigend). EN: Lasting need of page locks (only rising).
    lasting: usize,
    /// DE: Summe der aktiven Reservierungen. EN: Sum of active reservations.
    reserved: usize,
}

static LEDGER: Mutex<Ledger> = Mutex::new(Ledger {
    floor: None,
    lasting: 0,
    reserved: 0,
});

/// DE: Reservierter Teil des Sperrkontingents; erst nach dem Entsperren fallen lassen.
/// EN: Reserved share of the lock quota; drop only after unlocking.
pub(crate) struct Quota {
    bytes: usize,
}

/// DE: Meldet den dauerhaften Gesamtbedarf `bytes` der Seitensperren an und hebt das Minimum bei Bedarf an.
/// EN: Registers the lasting total need `bytes` of page locks, raising the minimum if needed.
///
/// # Errors
/// DE: Überlauf oder abgelehntes Anheben. EN: Overflow or a refused raise.
pub fn require(bytes: usize) -> Result<(), io::Error> {
    let mut ledger = ledger();
    let (lasting, reserved) = (ledger.lasting.max(bytes), ledger.reserved);
    apply(&mut ledger, lasting, reserved)
}

/// DE: Reserviert `bytes` bis zum Fallenlassen der Quota. EN: Reserves `bytes` until the quota is dropped.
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
        let mut ledger = ledger();
        ledger.reserved = ledger.reserved.saturating_sub(self.bytes);
        let (Some(floor), Ok((min, max))) = (ledger.floor, current()) else {
            return;
        };
        // DE: Senken ist kein Schutzaufruf: scheitert es, bleibt nur ein höheres Minimum (schwächt nichts).
        // EN: Lowering is not a protection call: if it fails, only a higher minimum remains (weakens nothing).
        if let Some(need) = target(floor, ledger.lasting, ledger.reserved)
            && need < min
        {
            let _ = set(need, max);
        }
    }
}

/// DE: Nötiges Minimum. EN: Required minimum.
pub(crate) fn target(floor: usize, lasting: usize, reserved: usize) -> Option<usize> {
    let margin = if reserved == 0 { 0 } else { MARGIN };
    floor
        .checked_add(lasting)?
        .checked_add(reserved)?
        .checked_add(margin)
}

fn ledger() -> MutexGuard<'static, Ledger> {
    // DE: Felder ändern sich nur nach erfolgreichem Setzen; ein Panic lässt sie konsistent.
    // EN: Fields change only after a successful set; a panic leaves them consistent.
    LEDGER.lock().unwrap_or_else(PoisonError::into_inner)
}

fn add(bytes: usize) -> Result<(), io::Error> {
    let mut ledger = ledger();
    let reserved = ledger
        .reserved
        .checked_add(bytes)
        .ok_or_else(|| io::Error::other("working set overflow"))?;
    let lasting = ledger.lasting;
    apply(&mut ledger, lasting, reserved)
}

/// DE: Hebt das Minimum auf den Zielwert an und übernimmt den neuen Stand erst danach.
/// EN: Raises the minimum to the target and only then commits the new state.
fn apply(ledger: &mut Ledger, lasting: usize, reserved: usize) -> Result<(), io::Error> {
    let (min, max) = current()?;
    let floor = *ledger.floor.get_or_insert(min);
    let need =
        target(floor, lasting, reserved).ok_or_else(|| io::Error::other("working set overflow"))?;
    if min < need {
        let new_max = need
            .checked_add(reserved)
            .ok_or_else(|| io::Error::other("working set overflow"))?;
        set(need, max.max(new_max))?;
    }
    ledger.lasting = lasting;
    ledger.reserved = reserved;
    Ok(())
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
