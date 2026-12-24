//! Secret regions from `memfd_secret` (#480): pages outside the kernel direct map, unswappable, excluded from
//! dumps (`MADV_DONTDUMP`) and absent in child processes (`MADV_DONTFORK`). No `mlock` (pages are locked
//! anyway); the kernel accounts the quota per user against `RLIMIT_MEMLOCK`.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

/// Explicitly permitted fallback to `mlock`.
static FALLBACK: AtomicBool = AtomicBool::new(false);

/// Permits, process-wide, the weaker memory (`mmap` + `mlock`) if `memfd_secret` is missing or its quota is
/// insufficient. Default: off (refuse). That memory is still locked and excluded from dumps, but reachable
/// through the direct map for root and kernel read bugs.
pub fn allow_without_secretmem(allow: bool) {
    FALLBACK.store(allow, Ordering::SeqCst);
}

fn quota_exhausted() -> io::Error {
    io::Error::new(
        io::ErrorKind::OutOfMemory,
        "secretmem quota (RLIMIT_MEMLOCK) exhausted",
    )
}

#[cfg(test)]
std::thread_local! {
    /// Test: deny this `madvise` advice.
    pub(crate) static DENY_ADVICE: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
    /// Test: address of the denied mapping.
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
    // SAFETY: The caller owns the page-aligned mapping of `len` bytes.
    unsafe { libc::madvise(base, len, advice) == 0 }
}

/// Creates a readable and writable mapping of `len` bytes (multiple of the page size); with `at` it replaces
/// exactly that own reserved range (`MAP_FIXED`).
///
/// # Errors
/// `memfd_secret` is missing or a step fails; nothing is left behind (with `at` the caller's
/// reservation stays).
pub(crate) fn map(len: usize, at: Option<*mut u8>) -> io::Result<*mut u8> {
    map_graded(len, at).map(|(base, _)| base)
}

/// Like [`map`]; `true` means: weaker memory from the fallback. Whoever keeps the mapping checks
/// [`fallback_allowed`] before every further use.
pub(crate) fn map_graded(len: usize, at: Option<*mut u8>) -> io::Result<(*mut u8, bool)> {
    match map_secret(len, at) {
        // Only after explicit permission.
        Err(_) if fallback_allowed() => map_locked(len, at).map(|base| (base, true)),
        result => result.map(|base| (base, false)),
    }
}

/// Is the weaker memory currently permitted?
pub(crate) fn fallback_allowed() -> bool {
    FALLBACK.load(Ordering::SeqCst)
}

/// Weaker replacement: anonymous memory locked with `mlock`; if locking fails there is no memory.
fn map_locked(len: usize, at: Option<*mut u8>) -> io::Result<*mut u8> {
    // SAFETY: New anonymous mapping or exactly our own region `at`; checked for MAP_FAILED.
    let map = unsafe {
        libc::mmap(
            at.map_or(core::ptr::null_mut(), <*mut u8>::cast),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE
                | libc::MAP_ANONYMOUS
                | if at.is_some() { libc::MAP_FIXED } else { 0 },
            -1,
            0,
        )
    };
    if map == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The mapping of `len` bytes just created is ours.
    let result = if unsafe { libc::mlock(map, len) } == 0 {
        seal_advice(map, len)
    } else {
        Err(quota_exhausted())
    };
    finish(map.cast(), len, at, result)
}

/// Both hints must succeed, else nothing runs.
fn seal_advice(map: *mut libc::c_void, len: usize) -> io::Result<()> {
    if advise(map, len, libc::MADV_DONTDUMP) && advise(map, len, libc::MADV_DONTFORK) {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// On failure discard the own mapping (with `at` the caller releases it).
fn finish(
    base: *mut u8,
    len: usize,
    at: Option<*mut u8>,
    result: io::Result<()>,
) -> io::Result<*mut u8> {
    if result.is_err() && at.is_none() {
        unmap(base, len);
    }
    result.map(|()| base)
}

fn map_secret(len: usize, at: Option<*mut u8>) -> io::Result<*mut u8> {
    within_limit(len)?;
    let size =
        libc::off_t::try_from(len).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: System call without pointers; the result is checked for an error.
    let fd = unsafe { libc::syscall(libc::SYS_memfd_secret, libc::O_CLOEXEC) };
    let fd = libc::c_int::try_from(fd).map_err(|_| io::Error::last_os_error())?;
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just opened and is ours; the mapping is checked for MAP_FAILED.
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
    // SAFETY: `fd` is ours; the mapping itself keeps the file open.
    unsafe { libc::close(fd) };
    if map == libc::MAP_FAILED {
        return Err(error);
    }
    let result = seal_advice(map, len).and_then(|()| probe(map.cast(), len));
    finish(map.cast(), len, at, result)
}

/// Region larger than the soft memlock limit → error (it is never raised).
fn within_limit(len: usize) -> io::Result<()> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: Valid pointer to our own structure.
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &raw mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let fits = limit.rlim_cur == libc::RLIM_INFINITY
        || u64::try_from(len).is_ok_and(|len| len <= limit.rlim_cur);
    if fits { Ok(()) } else { Err(quota_exhausted()) }
}

/// Populates every page through a write by the kernel (old signal mask, 8 bytes, zeroed afterwards): an
/// exhausted quota yields `EFAULT` there; an own access would get SIGBUS. The caller's signal mask and handlers
/// thus stay untouched.
fn probe(base: *mut u8, len: usize) -> io::Result<()> {
    const MASK_BYTES: usize = 8;
    // SAFETY: `sysconf` with a valid name.
    let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap_or(4096);
    for offset in (0..len).step_by(page) {
        // SAFETY: `offset + 8 <= len` (a multiple of the page size) in our own region; without a new mask only a query.
        //     Zeroing happens only after the kernel has populated the page.
        unsafe {
            let target = base.add(offset);
            let query = core::ptr::null::<libc::c_void>();
            if libc::syscall(
                libc::SYS_rt_sigprocmask,
                libc::SIG_BLOCK,
                query,
                target,
                MASK_BYTES,
            ) != 0
            {
                let error = io::Error::last_os_error();
                return Err(if error.raw_os_error() == Some(libc::EFAULT) {
                    quota_exhausted()
                } else {
                    error
                });
            }
            core::ptr::write_bytes(target, 0, MASK_BYTES);
        }
    }
    Ok(())
}

/// Unmaps; aborts if that fails.
pub(crate) fn unmap(base: *mut u8, len: usize) {
    // SAFETY: The caller owns the mapping, and nothing uses it any more.
    if unsafe { libc::munmap(base.cast(), len) } != 0 {
        std::process::abort();
    }
}

#[cfg(test)]
#[path = "secretmem_linux_tests.rs"]
mod tests;
