//! DE: Geheimbereiche aus `memfd_secret` (#480): Seiten außerhalb der Kernel-Direktabbildung, nicht auslagerbar,
//!     nicht in Speicherabzügen (`MADV_DONTDUMP`) und nicht in Kindprozessen (`MADV_DONTFORK`). `mlock` entfällt
//!     (die Seiten sind ohnehin gesperrt); das Kontingent zählt der Kernel je Benutzer gegen `RLIMIT_MEMLOCK`.
//! EN: Secret regions from `memfd_secret` (#480): pages outside the kernel direct map, unswappable, excluded from
//!     dumps (`MADV_DONTDUMP`) and absent in child processes (`MADV_DONTFORK`). No `mlock` (pages are locked
//!     anyway); the kernel accounts the quota per user against `RLIMIT_MEMLOCK`.

use std::io;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// DE/EN: Probe-Fenster für den SIGBUS-Handler / probe window for the SIGBUS handler.
static PROBE: Mutex<()> = Mutex::new(());
static START: AtomicUsize = AtomicUsize::new(0);
static END: AtomicUsize = AtomicUsize::new(0);
static PAGE: AtomicUsize = AtomicUsize::new(4096);
static FAILED: AtomicBool = AtomicBool::new(false);
/// DE/EN: Vorheriger SIGBUS-Handler, nur unter `PROBE` geschrieben / previous handler, written under `PROBE` only.
static mut PREVIOUS: core::mem::MaybeUninit<libc::sigaction> = core::mem::MaybeUninit::zeroed();

fn quota_exhausted() -> io::Error {
    io::Error::new(
        io::ErrorKind::OutOfMemory,
        "secretmem quota (RLIMIT_MEMLOCK) exhausted",
    )
}

#[cfg(test)]
std::thread_local! {
    /// DE/EN: Test: diesen `madvise`-Hinweis ablehnen / test: deny this `madvise` advice.
    pub(crate) static DENY_ADVICE: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
    /// DE/EN: Test: Adresse der abgelehnten Abbildung / test: address of the denied mapping.
    pub(crate) static ADVICE_ADDRESS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn advise(base: *mut libc::c_void, len: usize, advice: i32) -> bool {
    #[cfg(test)]
    if DENY_ADVICE.with(|deny| deny.get() == Some(advice)) {
        ADVICE_ADDRESS.with(|address| address.set(base.addr()));
        // SAFETY: Test-only deterministic syscall denial on this thread.
        unsafe { *libc::__errno_location() = libc::EINVAL };
        return false;
    }
    // SAFETY: Der Aufrufer besitzt die seitenausgerichtete Abbildung von `len` Bytes.
    unsafe { libc::madvise(base, len, advice) == 0 }
}

/// DE: Legt eine les- und schreibbare Abbildung von `len` Bytes (Vielfaches der Seitengröße) an; mit `at`
///     ersetzt sie genau diesen eigenen, reservierten Bereich (`MAP_FIXED`).
/// EN: Creates a readable and writable mapping of `len` bytes (multiple of the page size); with `at` it replaces
///     exactly that own reserved range (`MAP_FIXED`).
///
/// # Errors
/// DE/EN: `memfd_secret` fehlt oder ein Schritt scheitert; nichts bleibt zurück (bei `at` bleibt die Reservierung
/// des Aufrufers) / nothing is left behind (with `at` the caller's reservation stays).
pub(crate) fn map(len: usize, at: Option<*mut u8>) -> io::Result<*mut u8> {
    within_limit(len)?;
    let size =
        libc::off_t::try_from(len).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: Systemaufruf ohne Zeiger; das Ergebnis wird auf einen Fehler geprüft.
    let fd = unsafe { libc::syscall(libc::SYS_memfd_secret, libc::O_CLOEXEC) };
    let fd = libc::c_int::try_from(fd).map_err(|_| io::Error::last_os_error())?;
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` ist eben geöffnet und gehört uns; die Abbildung wird auf MAP_FAILED geprüft.
    let map = unsafe {
        if libc::ftruncate(fd, size) == 0 {
            libc::mmap(
                at.map_or(core::ptr::null_mut(), <*mut u8>::cast),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | if at.is_some() { libc::MAP_FIXED } else { 0 },
                fd,
                0,
            )
        } else {
            libc::MAP_FAILED
        }
    };
    let error = io::Error::last_os_error();
    // SAFETY: `fd` gehört uns; die Abbildung hält die Datei selbst offen.
    unsafe { libc::close(fd) };
    if map == libc::MAP_FAILED {
        return Err(error);
    }
    // DE: Beide Hinweise müssen gelingen, sonst kein Lauf. EN: Both hints must succeed, else nothing runs.
    if !(advise(map, len, libc::MADV_DONTDUMP) && advise(map, len, libc::MADV_DONTFORK)) {
        let error = io::Error::last_os_error();
        if at.is_none() {
            unmap(map.cast(), len);
        }
        return Err(error);
    }
    if let Err(error) = probe(map.cast(), len) {
        if at.is_none() {
            unmap(map.cast(), len);
        }
        return Err(error);
    }
    Ok(map.cast())
}

/// DE: Bereich größer als das weiche memlock-Limit → Fehler (PQKeep hebt nie an).
/// EN: Region larger than the soft memlock limit → error (PQKeep never raises it).
fn within_limit(len: usize) -> io::Result<()> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: Gültiger Zeiger auf eine eigene Struktur.
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &raw mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let fits = limit.rlim_cur == libc::RLIM_INFINITY
        || u64::try_from(len).is_ok_and(|len| len <= limit.rlim_cur);
    if fits { Ok(()) } else { Err(quota_exhausted()) }
}

/// DE: SIGBUS im Probe-Fenster: Ersatzseite (nur Nullen) einblenden und Fehler merken; sonst vorherigen
///     Handler wiederherstellen (der erneute Zugriff löst ihn aus). Nur signal-sichere Aufrufe.
/// EN: SIGBUS inside the probe window: map a zero page in place and record the failure; otherwise restore the
///     previous handler (the retried access triggers it). Async-signal-safe calls only.
extern "C" fn on_sigbus(_: libc::c_int, info: *mut libc::siginfo_t, _: *mut libc::c_void) {
    // SAFETY: Der Kernel übergibt gültige siginfo-Daten für SIGBUS.
    let address = unsafe { (*info).si_addr() }.addr();
    let (start, end) = (START.load(Ordering::SeqCst), END.load(Ordering::SeqCst));
    if (start..end).contains(&address) {
        let page = PAGE.load(Ordering::SeqCst);
        // SAFETY: Die Seite liegt im eigenen Probe-Bereich, der danach vollständig verworfen wird.
        unsafe {
            libc::mmap(
                core::ptr::without_provenance_mut(address & !(page - 1)),
                page,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED,
                -1,
                0,
            )
        };
        FAILED.store(true, Ordering::SeqCst);
    } else {
        // SAFETY: `PREVIOUS` wurde vor dem Öffnen des Fensters gesichert.
        unsafe {
            libc::sigaction(
                libc::SIGBUS,
                (&raw const PREVIOUS).cast(),
                core::ptr::null_mut(),
            )
        };
    }
}

/// DE: Berührt jede Seite einmal; ein erschöpftes Kontingent wird zum Fehler statt zum Absturz.
/// EN: Touches every page once; an exhausted quota becomes an error instead of a crash.
fn probe(base: *mut u8, len: usize) -> io::Result<()> {
    let _window = PROBE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: `sysconf` mit gültigem Namen.
    let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096);
    PAGE.store(page, Ordering::SeqCst);
    FAILED.store(false, Ordering::SeqCst);
    START.store(base.addr(), Ordering::SeqCst);
    END.store(base.addr() + len, Ordering::SeqCst);
    // SAFETY: Zeroed sigaction ist gültig; Handler mit SA_SIGINFO-Signatur; `PREVIOUS` nur unter `PROBE`.
    let installed = unsafe {
        let mut action: libc::sigaction = core::mem::zeroed();
        let handler: extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void) =
            on_sigbus;
        action.sa_sigaction = handler as usize;
        action.sa_flags = libc::SA_SIGINFO;
        libc::sigaction(libc::SIGBUS, &raw const action, (&raw mut PREVIOUS).cast()) == 0
    };
    if installed {
        for offset in (0..len).step_by(page) {
            // SAFETY: `offset < len` liegt im eigenen Bereich; geschrieben wird eine Null.
            unsafe { core::ptr::write_volatile(base.add(offset), 0) };
        }
        // SAFETY: Stellt den gesicherten Handler wieder her.
        unsafe {
            libc::sigaction(
                libc::SIGBUS,
                (&raw const PREVIOUS).cast(),
                core::ptr::null_mut(),
            )
        };
    }
    START.store(0, Ordering::SeqCst);
    END.store(0, Ordering::SeqCst);
    if !installed {
        return Err(io::Error::last_os_error());
    }
    if FAILED.load(Ordering::SeqCst) {
        Err(quota_exhausted())
    } else {
        Ok(())
    }
}

/// DE: Gibt eine Abbildung frei; scheitert das, endet der Prozess. EN: Unmaps; aborts if that fails.
pub(crate) fn unmap(base: *mut u8, len: usize) {
    // SAFETY: Der Aufrufer besitzt die Abbildung, und nichts benutzt sie mehr.
    if unsafe { libc::munmap(base.cast(), len) } != 0 {
        std::process::abort();
    }
}

#[cfg(test)]
#[path = "secretmem_linux_tests.rs"]
mod tests;
