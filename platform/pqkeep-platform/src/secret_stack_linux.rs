//! DE: Linux: `mmap`-Stack mit Guard-Page, `mlock`, `MADV_DONTDUMP`, Wechsel per `psm::on_stack`, Pool je Thread.
//! EN: Linux: `mmap` stack with guard page, `mlock`, `MADV_DONTDUMP`, switch via `psm::on_stack`, per-thread pool.

use super::{Probe, SecretStackError, size_bytes, wipe};
use std::cell::RefCell;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

/// DE: Seitengröße zur Laufzeit (nicht überall 4 KiB). EN: Page size at run time (not 4 KiB everywhere).
fn page_size() -> usize {
    // SAFETY: `sysconf` mit einem gültigen Namen hat keine weiteren Vorbedingungen.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size)
        .ok()
        .filter(|s| *s >= 4096)
        .unwrap_or(4096)
}

const CANARY: u8 = 0xA5;

struct Stack {
    map: *mut u8,
    usable: usize,
    page: usize,
}

impl Stack {
    fn new(usable: usize, page: usize) -> Result<Self, SecretStackError> {
        let total = usable + page;
        // SAFETY: Anonyme, private Abbildung ohne feste Adresse; das Ergebnis wird auf MAP_FAILED geprüft.
        let map = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                total,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if map == libc::MAP_FAILED {
            return Err(SecretStackError::Map(io::Error::last_os_error()));
        }
        let map = map.cast::<u8>();
        // SAFETY: `map..map + total` ist die eben angelegte Abbildung; die Guard-Page ist ihre erste Seite.
        let guard = unsafe { libc::mprotect(map.cast(), page, libc::PROT_NONE) };
        // SAFETY: Der benutzbare Teil liegt vollständig innerhalb der Abbildung hinter der Guard-Page.
        let locked = unsafe { libc::mlock(map.add(page).cast(), usable) };
        if guard != 0 || locked != 0 {
            let err = io::Error::last_os_error();
            // SAFETY: Die Abbildung gehört uns und wird nicht mehr benutzt.
            unsafe { libc::munmap(map.cast(), total) };
            return Err(if guard != 0 {
                SecretStackError::Map(err)
            } else {
                SecretStackError::Lock(err)
            });
        }
        // SAFETY: Beste Anstrengung (Speicherabzug ausnehmen, im Kindprozess nach fork leeren); Fehler sind unkritisch.
        unsafe {
            libc::madvise(map.add(page).cast(), usable, libc::MADV_DONTDUMP);
            libc::madvise(map.add(page).cast(), usable, libc::MADV_WIPEONFORK);
        }
        Ok(Self { map, usable, page })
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
        self.wipe();
        // SAFETY: Die Abbildung gehört uns (Guard-Page + benutzbarer Teil) und wird nicht mehr benutzt.
        unsafe {
            libc::munlock(self.base().cast(), self.usable);
            libc::munmap(self.map.cast(), self.usable + self.page);
        }
    }
}

std::thread_local! {
    static POOL: RefCell<Option<Stack>> = const { RefCell::new(None) };
}

pub(super) fn run<R>(
    size_kib: usize,
    f: impl FnOnce() -> R,
    probe: bool,
) -> Result<(R, Option<Probe>), SecretStackError> {
    let page = page_size();
    let usable = size_bytes(size_kib, page)?;
    let pooled = POOL.with(|pool| pool.borrow_mut().take());
    let (mut stack, fresh) = match pooled {
        Some(s) if s.usable >= usable && s.page == page => (s, false),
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
