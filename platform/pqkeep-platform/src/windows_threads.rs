//! DE: Thread-IDs eines Prozesses über einen Toolhelp-Schnappschuss (#149). EN: Thread ids of a process
//! via a Toolhelp snapshot (#149).

use std::io;

use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};

use crate::windows_fs::size_u32;

/// DE: Thread-IDs eines Prozesses; keine gefunden = Fehler. EN: Thread ids of a process; none = error.
pub(crate) fn threads_of(pid: u32) -> io::Result<Vec<u32>> {
    // SAFETY: Snapshot of all threads; the handle is closed below.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let mut entry = THREADENTRY32 {
        dwSize: size_u32(size_of::<THREADENTRY32>())?,
        cntUsage: 0,
        th32ThreadID: 0,
        th32OwnerProcessID: 0,
        tpBasePri: 0,
        tpDeltaPri: 0,
        dwFlags: 0,
    };
    let mut threads = Vec::new();
    // SAFETY: Valid snapshot handle; `entry` is initialized with its size and exclusively borrowed.
    let mut more = unsafe { Thread32First(snapshot, &raw mut entry) } != 0;
    while more {
        if entry.th32OwnerProcessID == pid {
            threads.push(entry.th32ThreadID);
        }
        // SAFETY: As above.
        more = unsafe { Thread32Next(snapshot, &raw mut entry) } != 0;
    }
    // SAFETY: Snapshot handle from above, closed exactly once.
    unsafe { CloseHandle(snapshot) };
    if threads.is_empty() {
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok(threads)
}
