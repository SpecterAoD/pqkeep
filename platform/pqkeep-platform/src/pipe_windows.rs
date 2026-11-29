//! DE: Datenfreie Bereitschaftsabfrage fuer einen exklusiven eigenen Pipe-Leser.
//! EN: Data-free readiness query for an exclusive own pipe reader.

use std::io;
use std::os::windows::io::{AsRawHandle, BorrowedHandle};
use windows_sys::Win32::Foundation::ERROR_BROKEN_PIPE;
use windows_sys::Win32::System::Pipes::PeekNamedPipe;

/// DE: Daten oder EOF bereit? Nur fuer den einzigen Leser einer eigenen anonymen
/// Pipe: keine parallelen Read-/Peek-Aufrufe am selben synchronen Handle.
/// Keine Nutzdaten kopieren; keine Handle-/Modus-/Rechteaenderung.
/// EN: Data or EOF ready? For the sole reader of an own anonymous pipe only;
/// no concurrent Read/Peek on the same synchronous handle. Copies no payload,
/// changes no handle mode or rights. Not a general asynchronous IO guarantee.
/// # Errors
/// DE/EN: Win32-Status; ungueltige/nicht-Pipe-Handles / invalid or non-pipe handles.
pub fn pipe_read_ready(handle: BorrowedHandle<'_>) -> io::Result<bool> {
    let mut available = 0;
    // SAFETY: The borrowed handle stays live throughout this synchronous query.
    // No payload buffer is supplied. All optional outputs are null except the
    // exclusive, aligned, initialized u32 count, which outlives the call.
    let ok = unsafe {
        PeekNamedPipe(
            handle.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            &raw mut available,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        return Ok(available != 0);
    }
    let error = io::Error::last_os_error();
    if error
        .raw_os_error()
        .and_then(|code| u32::try_from(code).ok())
        == Some(ERROR_BROKEN_PIPE)
    {
        return Ok(true);
    }
    Err(error)
}
