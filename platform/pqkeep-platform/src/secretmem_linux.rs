//! DE: Geheimbereiche aus `memfd_secret` (#480): Seiten außerhalb der Kernel-Direktabbildung, nicht auslagerbar,
//!     nicht in Speicherabzügen (`MADV_DONTDUMP`) und nicht in Kindprozessen (`MADV_DONTFORK`). `mlock` entfällt
//!     (die Seiten sind ohnehin gesperrt); das Kontingent zählt der Kernel je Benutzer gegen `RLIMIT_MEMLOCK`.
//! EN: Secret regions from `memfd_secret` (#480): pages outside the kernel direct map, unswappable, excluded from
//!     dumps (`MADV_DONTDUMP`) and absent in child processes (`MADV_DONTFORK`). No `mlock` (pages are locked
//!     anyway); the kernel accounts the quota per user against `RLIMIT_MEMLOCK`.

use std::io;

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
    Ok(map.cast())
}

/// DE: Gibt eine Abbildung frei; scheitert das, endet der Prozess. EN: Unmaps; aborts if that fails.
pub(crate) fn unmap(base: *mut u8, len: usize) {
    // SAFETY: Der Aufrufer besitzt die Abbildung, und nichts benutzt sie mehr.
    if unsafe { libc::munmap(base.cast(), len) } != 0 {
        std::process::abort();
    }
}
