//! DE: Windows-Gegenstück zu `PR_SET_DUMPABLE=0` (#149): Prozesse desselben Kontos dürfen PQKeep weder
//! lesen, beschreiben, debuggen noch dumpen. Geschützte Zugriffslisten am eigenen Prozess und an allen
//! zum Härtungszeitpunkt vorhandenen Threads. Später erzeugte Threads (z. B. Argon2-Lanes) behalten
//! vorerst die Standard-DACL (offen: #149 PR 1b); ihr Speicher ist über die Prozess-DACL geschützt.
//! OWNER RIGHTS nimmt dem Eigentümer das implizite Recht, die Liste zurückzusetzen. Jede Liste wird
//! zurückgelesen und mit [`crate::acl_bytes::limited`] geprüft; jeder Fehler bricht ab.
//! Grenze: Administratoren mit aktiviertem `SeDebugPrivilege` (wie root unter Linux).
//! EN: Windows counterpart of `PR_SET_DUMPABLE=0` (#149): processes of the same account must not read,
//! write, debug or dump PQKeep. Protected access lists on the own process and on all threads present at
//! hardening time. Threads created later (e.g. Argon2 lanes) keep the default DACL for now (open: #149
//! PR 1b); their memory is protected by the process DACL. OWNER RIGHTS removes the owner's
//! implicit right to reset the list. Every list is read back and checked with
//! [`crate::acl_bytes::limited`]; any error aborts. Limit: administrators with an enabled
//! `SeDebugPrivilege` (like root on Linux).

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::Authorization::{SE_KERNEL_OBJECT, SetSecurityInfo};
use windows_sys::Win32::Security::{
    ACL, ACL_REVISION, AddAccessAllowedAce, DACL_SECURITY_INFORMATION, InitializeAcl,
    PROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetCurrentThread, OpenThread,
};

use crate::acl_bytes::{OWNER_RIGHTS, SYSTEM, limited};
use crate::windows_acl_read::{descriptor_of, own_sids};
use crate::windows_fs::{check, size_u32};
use crate::windows_threads::threads_of;

/// DE/EN: `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE`.
const PROCESS_ALLOWED: u32 = 0x0010_1001;
/// DE/EN: `SYNCHRONIZE` – für Threads / for threads.
const THREAD_ALLOWED: u32 = 0x0010_0000;
/// DE/EN: `PROCESS_ALL_ACCESS` / `THREAD_ALL_ACCESS` (`STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE | 0xFFFF`).
const FULL: u32 = 0x001F_FFFF;
/// DE/EN: `READ_CONTROL | WRITE_DAC`.
const READ_WRITE_DAC: u32 = 0x0002_0000 | 0x0004_0000;

/// DE: Erst nach einem vollständig geprüften Durchlauf (Prozess und alle Threads) gesetzt. Die Prozess-DACL
/// allein ist kein Abschlussmerkmal: Ein abgebrochener Lauf kann sie schon gesetzt haben (Codex-Fund #473).
/// EN: Set only after a fully verified run (process and all threads). The process DACL alone is no
/// completion marker: an aborted run may already have set it (Codex finding #473).
static COMPLETE: AtomicBool = AtomicBool::new(false);

/// DE: Schränkt den Zugriff auf den eigenen Prozess und seine Threads ein und prüft das Ergebnis.
/// Mehrfacher Aufruf ist unschädlich.
/// EN: Restricts access to the own process and its threads and verifies the result. Repeated calls
/// are harmless.
/// # Errors
/// DE/EN: Win32-Fehler oder Prüfung fehlgeschlagen / Win32 error or verification failed.
pub fn restrict_process_access() -> io::Result<()> {
    // DE: Schon vollständig eingeschränkt: Threads lassen sich danach bewusst nicht mehr umschreiben. Nach
    // einem abgebrochenen Lauf scheitert ein neuer Lauf an den schon gesperrten Threads (fail-closed).
    // EN: Already fully restricted: threads deliberately cannot be rewritten afterwards. After an aborted
    // run a new run fails on the threads already locked (fail closed).
    if COMPLETE.load(Ordering::Acquire) {
        return Ok(());
    }
    let (user, _) = own_sids()?;
    let thread_acl = Acl::new(&user, THREAD_ALLOWED)?;
    // SAFETY: Pseudo-handle of the current process with full access; never closed.
    let process = unsafe { GetCurrentProcess() };
    apply(process, &Acl::new(&user, PROCESS_ALLOWED)?, PROCESS_ALLOWED)?;
    for tid in own_threads()? {
        // SAFETY: Opens a thread of this process by id; the handle is closed below.
        let handle = unsafe { OpenThread(READ_WRITE_DAC, 0, tid) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // DE: Über dasselbe Handle zurücklesen – ein neues dürfte READ_CONTROL nicht mehr bekommen.
        // EN: Read back via the same handle – a new one would no longer get READ_CONTROL.
        let result = apply(handle, &thread_acl, THREAD_ALLOWED);
        // SAFETY: Handle opened above, closed exactly once.
        unsafe { CloseHandle(handle) };
        result?;
    }
    if is_limited(process, PROCESS_ALLOWED)? {
        COMPLETE.store(true, Ordering::Release);
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

/// DE: Ist der Prozess vollständig eingeschränkt (Prozess-DACL geprüft und ein vollständiger Lauf von
/// [`restrict_process_access`])? Liest nur, ändert nichts.
/// EN: Is the process fully restricted (process DACL checked and a complete run of
/// [`restrict_process_access`])? Reads only, changes nothing.
/// # Errors
/// DE/EN: Win32-Fehler oder beschädigter Deskriptor / Win32 error or corrupt descriptor.
pub fn process_access_restricted() -> io::Result<bool> {
    // SAFETY: Pseudo-handle of the current process with full access; never closed.
    let process = unsafe { GetCurrentProcess() };
    Ok(COMPLETE.load(Ordering::Acquire) && is_limited(process, PROCESS_ALLOWED)?)
}

/// DE: Ist der aufrufende Thread eingeschränkt? Liest nur. EN: Is the calling thread restricted? Reads only.
/// # Errors
/// DE/EN: Win32-Fehler oder beschädigter Deskriptor / Win32 error or corrupt descriptor.
pub fn current_thread_access_restricted() -> io::Result<bool> {
    // SAFETY: Pseudo-handle of the current thread with full access; never closed.
    let thread = unsafe { GetCurrentThread() };
    is_limited(thread, THREAD_ALLOWED)
}

fn apply(handle: HANDLE, acl: &Acl, allowed: u32) -> io::Result<()> {
    // SAFETY: Valid handle with WRITE_DAC; `acl` is an initialized ACL that outlives the call.
    let error = unsafe {
        SetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            acl.as_ptr(),
            std::ptr::null(),
        )
    };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(error).unwrap_or(i32::MAX),
        ));
    }
    if is_limited(handle, allowed)? {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

fn is_limited(handle: HANDLE, allowed: u32) -> io::Result<bool> {
    let descriptor = descriptor_of(handle, DACL_SECURITY_INFORMATION)?;
    limited(&descriptor, &[SYSTEM], allowed).ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// DE: Eigene Zugriffsliste: SYSTEM voll, OWNER RIGHTS und eigenes Konto nur `allowed`.
/// EN: Own access list: SYSTEM full, OWNER RIGHTS and the own account only `allowed`.
struct Acl(Vec<u64>);

impl Acl {
    fn new(user: &[u8], allowed: u32) -> io::Result<Self> {
        let entries = [(SYSTEM, FULL), (OWNER_RIGHTS, allowed), (user, allowed)];
        // DE: ACL-Kopf 8 + je ACE Kopf/Maske 8 + SID. EN: ACL header 8 + per ACE header/mask 8 + SID.
        let bytes = 8 + entries.iter().map(|(sid, _)| 8 + sid.len()).sum::<usize>();
        let mut buffer = vec![0u64; bytes.div_ceil(8)];
        let acl: *mut ACL = buffer.as_mut_ptr().cast();
        let size = size_u32(bytes)?;
        // SAFETY: The buffer has at least `bytes` bytes, is 8-byte aligned and exclusively borrowed.
        check(unsafe { InitializeAcl(acl, size, ACL_REVISION) })?;
        for (sid, mask) in entries {
            let sid = sid.as_ptr().cast_mut().cast();
            // SAFETY: Initialized ACL with room for this ACE; `sid` is a valid SID only read by the call.
            check(unsafe { AddAccessAllowedAce(acl, ACL_REVISION, mask, sid) })?;
        }
        Ok(Self(buffer))
    }

    fn as_ptr(&self) -> *mut ACL {
        self.0.as_ptr().cast_mut().cast()
    }
}

fn own_threads() -> io::Result<Vec<u32>> {
    // SAFETY: Plain query of the own process id.
    let pid = unsafe { GetCurrentProcessId() };
    threads_of(pid)
}
