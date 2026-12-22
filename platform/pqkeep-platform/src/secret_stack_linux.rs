//! DE: Linux: Stack aus `memfd_secret` (#480) hinter einer Guard-Page, Wechsel per `psm::on_stack`, Pool je Thread.
//! EN: Linux: stack from `memfd_secret` (#480) behind a guard page, switch via `psm::on_stack`, per-thread pool.

use super::{Probe, SecretStackError, size_bytes, wipe};
use std::cell::RefCell;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

/// DE: Seitengröße zur Laufzeit (nicht überall 4 KiB). EN: Page size at run time (not 4 KiB everywhere).
fn page_size() -> Result<usize, SecretStackError> {
    // SAFETY: `sysconf` mit einem gültigen Namen hat keine weiteren Vorbedingungen.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size)
        .ok()
        .filter(|s| *s >= 4096 && s.is_power_of_two())
        .ok_or_else(|| SecretStackError::Map(io::Error::other("invalid system page size")))
}

const CANARY: u8 = 0xA5;

struct Stack {
    map: *mut u8,
    usable: usize,
    page: usize,
    pid: libc::pid_t,
    /// DE/EN: Schwächerer Speicher aus dem erlaubten Rückfall / weaker memory from the permitted fallback.
    weaker: bool,
}

impl Stack {
    fn new(usable: usize, page: usize) -> Result<Self, SecretStackError> {
        let total = usable + page;
        // SAFETY: Reservierung ohne Zugriffsrechte und ohne feste Adresse; das Ergebnis wird auf MAP_FAILED geprüft.
        let map = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                total,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if map == libc::MAP_FAILED {
            return Err(SecretStackError::Map(io::Error::last_os_error()));
        }
        let map = map.cast::<u8>();
        // DE: Erste Seite bleibt Guard-Page (PROT_NONE); dahinter der Nutzteil aus memfd_secret.
        // EN: The first page stays the guard page (PROT_NONE); behind it the usable part from memfd_secret.
        // SAFETY: Der Nutzteil liegt vollständig in der eben reservierten Abbildung hinter der Guard-Page.
        let usable_base = unsafe { map.add(page) };
        let weaker = match crate::secretmem_linux::map_graded(usable, Some(usable_base)) {
            Ok((_, weaker)) => weaker,
            Err(err) => {
                release(map, total);
                return Err(if err.kind() == io::ErrorKind::OutOfMemory {
                    SecretStackError::Lock(err)
                } else {
                    SecretStackError::Map(err)
                });
            }
        };
        // SAFETY: getpid has no failure mode on Linux.
        let pid = unsafe { libc::getpid() };
        Ok(Self {
            map,
            usable,
            page,
            pid,
            weaker,
        })
    }

    /// DE: Passt der Stack aus dem Pool? Schwächerer Speicher nur, solange der Rückfall erlaubt ist.
    /// EN: Does the pooled stack fit? Weaker memory only while the fallback is permitted.
    fn reusable(&self, usable: usize, page: usize, pid: libc::pid_t) -> bool {
        self.usable >= usable
            && self.page == page
            && self.pid == pid
            && (!self.weaker || crate::secretmem_linux::fallback_allowed())
    }

    fn base(&self) -> *mut u8 {
        // SAFETY: Die Guard-Page liegt am Anfang der Abbildung, dahinter beginnt der benutzbare Teil.
        unsafe { self.map.add(self.page) }
    }

    fn wipe(&mut self) {
        // SAFETY: Der benutzbare Teil gehört uns, ist seitenausgerichtet und läuft gerade auf keinem Stack.
        unsafe { wipe(self.base(), self.usable) };
    }

    fn fill_canary(&mut self) {
        // SAFETY: Der benutzbare Teil gehört uns und wird gerade nicht benutzt.
        unsafe { core::ptr::write_bytes(self.base(), CANARY, self.usable) };
    }

    /// DE: Tiefe vom oberen Ende bis zum ersten veränderten Byte. EN: Depth from the top to the first changed byte.
    fn high_water(&self) -> usize {
        let changed = (0..self.usable).find(|&at| {
            // SAFETY: Eigener, vollständig mit Canary beschriebener und derzeit ausgesetzter Stack.
            unsafe { core::ptr::read_volatile(self.base().add(at)) != CANARY }
        });
        self.usable - changed.unwrap_or(self.usable)
    }

    fn is_clean(&self) -> bool {
        (0..self.usable).all(|at| {
            // SAFETY: Der eigene Stack wurde unmittelbar zuvor vollständig genullt.
            unsafe { core::ptr::read_volatile(self.base().add(at)) == 0 }
        })
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        // DE: Nach `fork` fehlt der Nutzteil im Kind (MADV_DONTFORK). Dort kann inzwischen fremder Speicher liegen:
        //     nichts überschreiben und nur die geerbte Guard-Page freigeben.
        // EN: After `fork` the usable part is absent in the child (MADV_DONTFORK). Unrelated memory may live there
        //     by now: wipe nothing and release only the inherited guard page.
        // SAFETY: getpid has no failure mode on Linux.
        if self.pid == unsafe { libc::getpid() } {
            self.wipe();
            release(self.map, self.usable + self.page);
        } else {
            release(self.map, self.page);
        }
    }
}

/// DE: Nach dem Wipe oder vor privater Nutzung freigeben (Guard-Page und Nutzteil); Fehler beendet den Prozess.
/// EN: Release after wiping or before private use (guard page and usable part); failure aborts the process.
fn release(map: *mut u8, total: usize) {
    crate::secretmem_linux::unmap(map, total);
}

std::thread_local! {
    static POOL: RefCell<Option<Stack>> = const { RefCell::new(None) };
}

pub(super) fn run<R>(
    size_kib: usize,
    f: impl FnOnce() -> R,
    probe: bool,
) -> Result<(R, Option<Probe>), SecretStackError> {
    let page = page_size()?;
    let usable = size_bytes(size_kib, page)?;
    // SAFETY: getpid has no failure mode on Linux. The mapping is not inherited across fork (MADV_DONTFORK).
    let pid = unsafe { libc::getpid() };
    let pooled = POOL.with(|pool| pool.borrow_mut().take());
    let (mut stack, fresh) = match pooled {
        Some(s) if s.reusable(usable, page, pid) => (s, false),
        other => {
            drop(other);
            (Stack::new(usable, page)?, true)
        }
    };
    if probe {
        stack.fill_canary();
    }
    // SAFETY: `base..base + usable` ist unser gesperrter, ausreichend großer Stack mit Guard-Page und gehört
    // niemand anderem; `on_stack` wechselt nur für die Dauer des Aufrufs, ein Panic wird innen abgefangen.
    let outcome = unsafe {
        psm::on_stack(stack.base(), stack.usable, || {
            catch_unwind(AssertUnwindSafe(f))
        })
    };
    let high_water = if probe { stack.high_water() } else { 0 };
    stack.wipe();
    let probe = probe.then(|| Probe {
        high_water,
        clean: stack.is_clean(),
        stack_kib: stack.usable / 1024,
        fresh,
    });
    POOL.with(|pool| *pool.borrow_mut() = Some(stack));
    match outcome {
        Ok(value) => Ok((value, probe)),
        Err(payload) => resume_unwind(payload),
    }
}

#[cfg(test)]
#[path = "secret_stack_linux_tests.rs"]
mod tests;
