//! DE: Geprüfte Windows-Fiber-Seitengeometrie und Sperre. EN: Verified Windows fiber page geometry and lock.

use super::{Ctx, SecretStackError};
use core::ffi::c_void;
use std::io;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_NOACCESS, PAGE_READWRITE, VirtualAlloc, VirtualLock,
    VirtualProtect, VirtualQuery,
};
use windows_sys::Win32::System::SystemInformation::{GetNativeSystemInfo, SYSTEM_INFO};
use windows_sys::Win32::System::Threading::GetCurrentThreadStackLimits;

fn query(address: usize) -> Result<MEMORY_BASIC_INFORMATION, SecretStackError> {
    // SAFETY: Zero is a valid initial representation; VirtualQuery fills the structure.
    let mut info: MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
    // SAFETY: Querying our own address space does not read page contents.
    let read = unsafe {
        VirtualQuery(
            address as *const c_void,
            &raw mut info,
            core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if read != core::mem::size_of::<MEMORY_BASIC_INFORMATION>() {
        return Err(SecretStackError::Map(io::Error::last_os_error()));
    }
    Ok(info)
}

pub(super) fn invalid_layout() -> SecretStackError {
    SecretStackError::Map(io::Error::other("unverified fiber stack layout"))
}

fn bounds(ctx: &Ctx<'_>) -> Result<(usize, usize), SecretStackError> {
    let (mut low, mut high) = (0usize, 0usize);
    // SAFETY: Both pointers are valid output variables.
    unsafe { GetCurrentThreadStackLimits(&raw mut low, &raw mut high) };
    let marker = 0u8;
    let current = &raw const marker as usize;
    let info = query(current)?;
    let base = info.AllocationBase as usize;
    let extent = high.checked_sub(base).ok_or_else(invalid_layout)?;
    if base == 0
        || base > low
        || current < low
        || current >= high
        || !base.is_multiple_of(ctx.page)
        || !high.is_multiple_of(ctx.page)
        || extent < ctx.size + ctx.page
        || query(high - 1)?.AllocationBase as usize != base
        || query(base)?.AllocationBase as usize != base
    {
        return Err(invalid_layout());
    }
    Ok((base, high))
}

pub(super) fn prepare(ctx: &mut Ctx<'_>) -> Result<(), SecretStackError> {
    let (base, high) = bounds(ctx)?;
    let extent = high - base;
    // DE: Auch reservierte Fiber-Seiten vollständig committen; dadurch gibt es kein nachwachsendes Loch.
    // EN: Commit every reserved fiber page, so no unprotected stack growth remains.
    // SAFETY: The queried interval belongs to one reserved fiber allocation.
    if unsafe { VirtualAlloc(base as *const c_void, extent, MEM_COMMIT, PAGE_READWRITE) }.is_null()
    {
        return Err(SecretStackError::Map(io::Error::last_os_error()));
    }
    let mut old = 0u32;
    // SAFETY: The entire interval belongs to one committed fiber allocation.
    if unsafe {
        VirtualProtect(
            (base + ctx.page) as *const c_void,
            extent - ctx.page,
            PAGE_READWRITE,
            &raw mut old,
        )
    } == 0
    {
        return Err(SecretStackError::Map(io::Error::last_os_error()));
    }
    // SAFETY: This low page is in the same committed allocation and below the current frame.
    if unsafe { VirtualProtect(base as *const c_void, ctx.page, PAGE_NOACCESS, &raw mut old) } == 0
    {
        return Err(SecretStackError::Map(io::Error::last_os_error()));
    }
    for address in (base..high).step_by(ctx.page) {
        let page_info = query(address)?;
        let expected = if address == base {
            PAGE_NOACCESS
        } else {
            PAGE_READWRITE
        };
        if page_info.AllocationBase as usize != base
            || page_info.State != MEM_COMMIT
            || page_info.Protect != expected
        {
            return Err(invalid_layout());
        }
    }
    // DE: Reservierung auf die tatsächliche Sperrlänge erweitern (#456). EN: Extend the reservation to the actual lock length (#456).
    ctx.quota.grow_to(extent).map_err(SecretStackError::Lock)?;
    let lock_start = base + ctx.page;
    // SAFETY: All pages in the range were verified committed and writable.
    if unsafe { VirtualLock(lock_start as *const c_void, high - lock_start) } == 0 {
        return Err(SecretStackError::Lock(io::Error::last_os_error()));
    }
    ctx.low = lock_start;
    ctx.high = high;
    Ok(())
}

pub(super) fn page_size() -> Result<usize, SecretStackError> {
    // SAFETY: Zeroed SYSTEM_INFO is valid before the OS fills it.
    let mut system: SYSTEM_INFO = unsafe { core::mem::zeroed() };
    // SAFETY: The output pointer is valid.
    unsafe { GetNativeSystemInfo(&raw mut system) };
    let page = system.dwPageSize as usize;
    if page < 4096 || !page.is_power_of_two() {
        return Err(invalid_layout());
    }
    Ok(page)
}
