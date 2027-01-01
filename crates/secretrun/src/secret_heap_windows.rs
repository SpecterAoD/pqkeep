//! Windows: page size and the message before an abort.

use crate::Error;
use std::io;
use windows_sys::Win32::Storage::FileSystem::WriteFile;
use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE};
use windows_sys::Win32::System::SystemInformation::{GetNativeSystemInfo, SYSTEM_INFO};

/// Largest alignment a request may have.
pub(super) const MIN_PAGE: usize = 4096;

/// Page size at run time.
pub(crate) fn page_size() -> Result<usize, Error> {
    let mut system = SYSTEM_INFO::default();
    // SAFETY: Valid pointer to our own structure.
    unsafe { GetNativeSystemInfo(&raw mut system) };
    checked(system.dwPageSize)
}

fn checked(page_size: u32) -> Result<usize, Error> {
    usize::try_from(page_size)
        .ok()
        .filter(|s| *s >= MIN_PAGE && s.is_power_of_two())
        .ok_or_else(|| Error::Map(io::Error::other("invalid page size")))
}

/// Writes to `stderr` without lock or allocation (errors are ignored).
pub(super) fn report(message: &[u8]) {
    let len = u32::try_from(message.len()).unwrap_or(0);
    let mut written = 0;
    // SAFETY: `message` is a valid buffer of `len` bytes, `written` our own variable; a failure is not critical.
    unsafe {
        WriteFile(
            GetStdHandle(STD_ERROR_HANDLE),
            message.as_ptr(),
            len,
            &raw mut written,
            core::ptr::null_mut(),
        )
    };
}

#[cfg(test)]
#[path = "secret_heap_windows_tests.rs"]
mod tests;
