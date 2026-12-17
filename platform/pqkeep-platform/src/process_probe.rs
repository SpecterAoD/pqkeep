//! DE: Nur Test-Feature `process-probe` (#149): versucht von außen, einen fremden Prozess desselben Kontos
//! und seine Threads mit Rechten zu öffnen, die Speicher, Register, Handles oder die Zugriffsliste
//! preisgeben. Liest nie selbst Speicher; ein erfolgreich geöffnetes Handle wird sofort geschlossen.
//! EN: Test feature `process-probe` only (#149): tries from outside to open another process of the same
//! account and its threads with rights that expose memory, registers, handles or the access list. Never
//! reads memory itself; a successfully opened handle is closed immediately.

use std::io;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{AdjustTokenPrivileges, TOKEN_ADJUST_PRIVILEGES};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, OpenThread,
};

use crate::windows_fs::check;
use crate::windows_threads::threads_of;

/// DE/EN: `PROCESS_VM_READ`, `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`, `PROCESS_CREATE_THREAD`,
/// `PROCESS_DUP_HANDLE`, `WRITE_DAC`, `WRITE_OWNER`.
const PROCESS_RIGHTS: [(&str, u32); 7] = [
    ("vm_read", 0x0010),
    ("vm_write", 0x0020),
    ("vm_operation", 0x0008),
    ("create_thread", 0x0002),
    ("dup_handle", 0x0040),
    ("write_dac", 0x0004_0000),
    ("write_owner", 0x0008_0000),
];
/// DE/EN: `THREAD_GET_CONTEXT`, `THREAD_SET_CONTEXT`, `THREAD_SUSPEND_RESUME`, `WRITE_DAC`.
const THREAD_RIGHTS: [(&str, u32); 4] = [
    ("thread_get_context", 0x0008),
    ("thread_set_context", 0x0010),
    ("thread_suspend", 0x0002),
    ("thread_write_dac", 0x0004_0000),
];

/// DE: Namen aller Rechte, die geöffnet werden konnten (leer = nichts preisgegeben).
/// EN: Names of all rights that could be opened (empty = nothing exposed).
/// # Errors
/// DE/EN: Thread-Liste nicht lesbar oder keine Threads gefunden (Messfehler) / thread list unreadable
/// or no threads found (measurement error).
pub fn granted(pid: u32) -> io::Result<Vec<&'static str>> {
    drop_privileges()?;
    let mut found = Vec::new();
    for (name, right) in PROCESS_RIGHTS {
        // SAFETY: Plain open by process id; a returned handle is owned here and closed by `opened`.
        let handle = unsafe { OpenProcess(right, 0, pid) };
        if opened(handle) {
            found.push(name);
        }
    }
    let threads = threads_of(pid)?;
    for (name, right) in THREAD_RIGHTS {
        let mut any = false;
        for &tid in &threads {
            // SAFETY: Plain open by thread id; a returned handle is owned here and closed by `opened`.
            let handle = unsafe { OpenThread(right, 0, tid) };
            any |= opened(handle);
        }
        if any {
            found.push(name);
        }
    }
    Ok(found)
}

/// DE: Schaltet alle Privilegien dieses (Test-)Prozesses ab: Ein Admin mit aktiviertem
/// `SeDebugPrivilege` umgeht jede Zugriffsliste (außerhalb des Bedrohungsmodells, wie root). Gemessen
/// wird so das eigene Konto ohne Sonderrechte.
/// EN: Disables all privileges of this (test) process: an admin with an enabled `SeDebugPrivilege`
/// bypasses any access list (out of scope, like root). This measures the own account without special
/// privileges.
fn drop_privileges() -> io::Result<()> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: Pseudo-handle of the current process; `token` receives a handle closed below.
    check(unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &raw mut token)
    })?;
    // SAFETY: Valid token with TOKEN_ADJUST_PRIVILEGES; DisableAllPrivileges ignores the other inputs.
    let ok = unsafe {
        AdjustTokenPrivileges(
            token,
            1,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    // SAFETY: `token` was opened above and is closed exactly once.
    unsafe { CloseHandle(token) };
    check(ok)
}

fn opened(handle: HANDLE) -> bool {
    if handle.is_null() {
        return false;
    }
    // SAFETY: Non-null handle returned by OpenProcess/OpenThread above, closed exactly once.
    unsafe { CloseHandle(handle) };
    true
}
