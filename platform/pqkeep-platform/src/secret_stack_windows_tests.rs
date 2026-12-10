//! DE: Native Fiber-Seitenabdeckung. EN: Native fiber page coverage.
#![allow(clippy::unwrap_used)]

use super::run;
use core::ffi::c_void;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_NOACCESS, PAGE_READWRITE, VirtualQuery,
};
use windows_sys::Win32::System::ProcessStatus::{
    K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION,
};
use windows_sys::Win32::System::SystemInformation::{GetNativeSystemInfo, SYSTEM_INFO};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThreadStackLimits};

fn query(address: usize) -> Option<MEMORY_BASIC_INFORMATION> {
    // SAFETY: Zeroed query structure is valid and the OS writes to it.
    let mut info: MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
    // SAFETY: The output structure is writable and the queried address is in our own process.
    let read = unsafe {
        VirtualQuery(
            address as *const c_void,
            &raw mut info,
            core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    (read == core::mem::size_of::<MEMORY_BASIC_INFORMATION>()).then_some(info)
}

#[test]
fn entire_fiber_stack_is_locked_above_a_hard_barrier() {
    let result = run(
        64,
        || {
            // SAFETY: All output structures are valid; calls inspect only this process.
            let mut system: SYSTEM_INFO = unsafe { core::mem::zeroed() };
            // SAFETY: The OS fills the valid output structure.
            unsafe { GetNativeSystemInfo(&raw mut system) };
            let page = system.dwPageSize as usize;
            let mut low = 0usize;
            let mut high = 0usize;
            // SAFETY: Both stack-bound output pointers are writable.
            unsafe { GetCurrentThreadStackLimits(&raw mut low, &raw mut high) };
            let marker = 0u8;
            let current = &raw const marker as usize;
            assert!(low <= current && current < high);
            let base = query(current).unwrap().AllocationBase as usize;
            assert!(base <= low && high - base >= 64 * 1024);
            for address in (base..high).step_by(page) {
                let info = query(address).unwrap();
                assert_eq!(info.AllocationBase as usize, base);
                assert_eq!(info.State, MEM_COMMIT);
                assert_eq!(
                    info.Protect,
                    if address == base {
                        PAGE_NOACCESS
                    } else {
                        PAGE_READWRITE
                    }
                );
                if address == base {
                    continue;
                }
                // SAFETY: Zero is a valid initial query representation.
                let mut item: PSAPI_WORKING_SET_EX_INFORMATION = unsafe { core::mem::zeroed() };
                item.VirtualAddress = address as *mut c_void;
                let bytes = u32::try_from(core::mem::size_of_val(&item)).unwrap();
                // SAFETY: The query buffer has the exact size provided to the OS.
                let ok = unsafe {
                    K32QueryWorkingSetEx(GetCurrentProcess(), (&raw mut item).cast(), bytes)
                };
                assert_ne!(ok, 0, "working-set measurement failed");
                // SAFETY: The successful query initialized the attribute block.
                let bits = unsafe { item.VirtualAttributes.Flags };
                assert_ne!(bits & 1, 0, "page not in working set");
                assert_ne!(bits & (1 << 22), 0, "fiber page not locked");
            }
        },
        false,
    );
    assert!(result.is_ok(), "fiber setup failed: {result:?}");
}
