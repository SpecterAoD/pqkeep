//! Windows process reader: the writable memory from `VirtualQuery`, split where the lock state of the pages changes, read
//! with `ReadProcessMemory`.

use super::{Hits, Region, scan_regions};
use std::io;
use std::sync::{Mutex, PoisonError};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_READWRITE, PAGE_WRITECOPY, VirtualQuery,
};
use windows_sys::Win32::System::ProcessStatus::{
    PSAPI_WORKING_SET_EX_INFORMATION, QueryWorkingSetEx,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

const PAGE: usize = 4096;
/// Pages per question to the system.
const BATCH: usize = 256;
const ATTEMPTS: usize = 3;
const WRITABLE: u32 =
    PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

/// Scans the whole process. Only memory that was proven to be released meanwhile permits a fresh attempt.
pub fn scan(needles: &[&[u8]]) -> Vec<Hits> {
    /// A search on another thread would release its large buffer in the middle of this one.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _guard = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    for attempt in 1..=ATTEMPTS {
        let mut released = false;
        let result = scan_regions(&regions(), needles, |at, buf| {
            let result = read_exact(at, buf);
            released = result.is_err() && !all_readable(at, buf.len());
            result
        });
        match result {
            Ok(hits) => return hits,
            Err(_) if released && attempt < ATTEMPTS => {}
            Err(error) => panic!("incomplete scan of own process memory: {error}"),
        }
    }
    unreachable!()
}

/// The pages from `address` on with the same state; `None` at the end of the address space.
fn query(address: usize) -> Option<MEMORY_BASIC_INFORMATION> {
    let mut found = MEMORY_BASIC_INFORMATION::default();
    let size = size_of_val(&found);
    // SAFETY: Only asks for the state of an address; valid pointer to our own structure and its size.
    let len = unsafe { VirtualQuery(std::ptr::without_provenance(address), &raw mut found, size) };
    (len == size).then_some(found)
}

fn is_readable(found: &MEMORY_BASIC_INFORMATION) -> bool {
    found.State == MEM_COMMIT && found.Protect & WRITABLE != 0 && found.Protect & PAGE_GUARD == 0
}

/// Writable memory without guard pages, by address.
pub(super) fn regions() -> Vec<Region> {
    // Growing the list would release memory that it already names.
    let mut regions = Vec::with_capacity(1 << 14);
    let mut address = 0;
    while let Some(found) = query(address) {
        let start = found.BaseAddress.addr();
        address = start + found.RegionSize;
        if is_readable(&found) {
            let name = match found.Type {
                MEM_IMAGE => "[image]",
                MEM_MAPPED => "[mapped]",
                _ => "[private]",
            };
            split_by_lock(&mut regions, name, start, address);
        }
    }
    assert!(!regions.is_empty() && regions.len() < regions.capacity());
    regions
}

fn split_by_lock(regions: &mut Vec<Region>, name: &str, start: usize, end: usize) {
    let first = regions.len();
    let mut at = start;
    while at < end {
        let pages = ((end - at) / PAGE).min(BATCH);
        for locked in locked_pages(at, pages) {
            let locked_kb = u64::from(locked) * (PAGE as u64 / 1024);
            let next = (at + PAGE) as u64;
            match regions[first..].last_mut() {
                Some(last) if (last.locked_kb > 0) == locked => {
                    last.end = next;
                    last.locked_kb += locked_kb;
                }
                _ => regions.push(Region {
                    name: name.to_string(),
                    start: at as u64,
                    end: next,
                    locked_kb,
                }),
            }
            at += PAGE;
        }
    }
}

fn locked_pages(start: usize, pages: usize) -> impl Iterator<Item = bool> {
    const VALID: usize = 1;
    const LOCKED: usize = 1 << 22;
    let mut list = [PSAPI_WORKING_SET_EX_INFORMATION::default(); BATCH];
    for (i, page) in list.iter_mut().enumerate() {
        page.VirtualAddress = std::ptr::without_provenance_mut(start + i * PAGE);
    }
    let size = u32::try_from(pages * size_of_val(&list[0])).unwrap();
    // SAFETY: Handle of this process; `size` bytes of our own list, which has at least `pages` entries.
    let done = unsafe { QueryWorkingSetEx(GetCurrentProcess(), list.as_mut_ptr().cast(), size) };
    assert_ne!(done, 0, "{}", io::Error::last_os_error());
    list.into_iter().take(pages).map(|page| {
        // SAFETY: Every bit pattern of the union is a valid number.
        let flags = unsafe { page.VirtualAttributes.Flags };
        flags & (VALID | LOCKED) == VALID | LOCKED
    })
}

/// Any missing byte is an error.
pub(super) fn read_exact(at: u64, buf: &mut [u8]) -> io::Result<()> {
    let mut len = 0;
    let from = std::ptr::without_provenance(usize::try_from(at).unwrap());
    // SAFETY: The system checks the source and writes at most `buf.len()` bytes to `buf`.
    let done = unsafe {
        ReadProcessMemory(
            GetCurrentProcess(),
            from,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &raw mut len,
        )
    };
    if done == 0 {
        return Err(io::Error::last_os_error());
    }
    if len != buf.len() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(())
}

/// Is `start..start + len` still completely readable?
pub(super) fn all_readable(start: u64, len: usize) -> bool {
    let mut at = usize::try_from(start).unwrap();
    let end = at + len;
    while at < end {
        match query(at) {
            Some(found) if is_readable(&found) => at = found.BaseAddress.addr() + found.RegionSize,
            _ => return false,
        }
    }
    true
}
