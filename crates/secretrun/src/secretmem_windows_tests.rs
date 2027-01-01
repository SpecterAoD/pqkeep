//! Permission, lock, release and refusal of the memory.
#![allow(clippy::unwrap_used)]

use super::{allocate, unmap, working_set};
use crate::locked_memory::{is_locked, isolated_test};
use std::io::ErrorKind;
use std::process::Command;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOB_OBJECT_LIMIT_WORKINGSET, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use windows_sys::Win32::System::Memory::{MEM_FREE, MEMORY_BASIC_INFORMATION, VirtualQuery};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

const PAGE: usize = 4096;
const MIB: usize = 1 << 20;
const CHILD: &str = "SECRETRUN_WINDOWS_MEMORY_CHILD";

fn is_free(base: *const u8) -> bool {
    let mut info = MEMORY_BASIC_INFORMATION::default();
    // SAFETY: Valid pointer to our own structure and its size.
    let size = unsafe { VirtualQuery(base.cast(), &raw mut info, size_of_val(&info)) };
    assert_eq!(size, size_of_val(&info));
    info.State == MEM_FREE
}

#[test]
fn memory_needs_permission() {
    let error = allocate(PAGE, false).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported);
}

#[test]
fn every_page_is_zeroed_and_locked() {
    let ordinary = vec![1u8; 8 * PAGE];
    assert!(!is_locked(ordinary.as_ptr().addr()), "negative control");
    for pages in [1, 300, 4096] {
        let base = allocate(pages * PAGE, true).unwrap();
        for page in 0..pages {
            // SAFETY: Inside our own memory.
            let start = unsafe { base.add(page * PAGE) };
            // SAFETY: As above; the system hands out initialized pages.
            let bytes = unsafe { core::slice::from_raw_parts(start, PAGE) };
            assert!(bytes.iter().all(|byte| *byte == 0));
            assert!(is_locked(start.addr()), "page {page} of {pages}");
        }
        unmap(base, pages * PAGE);
    }
}

#[test]
fn too_much_memory_is_refused_and_leaves_the_rest_usable() {
    for len in [1 << 46, usize::MAX & !(PAGE - 1)] {
        assert!(allocate(len, true).is_err(), "{len}");
    }
    let base = allocate(PAGE, true).unwrap();
    assert!(is_locked(base.addr()));
    unmap(base, PAGE);
}

/// Each case but the control releases something wrong, which must end the process.
#[test]
fn a_failed_release_aborts() {
    const CHILD: &str = "SECRETRUN_WINDOWS_RELEASE_CHILD";
    if let Ok(case) = std::env::var(CHILD) {
        let base = allocate(PAGE, true).unwrap();
        match case.as_str() {
            "twice" => unmap(base, PAGE),
            "unlocked" => {
                // SAFETY: Our own locked page.
                let done = unsafe { super::VirtualUnlock(base.cast(), PAGE) };
                assert_ne!(done, 0);
            }
            _ => assert_eq!(case, "control"),
        }
        unmap(base, PAGE);
        return;
    }
    for (case, ends) in [("control", false), ("twice", true), ("unlocked", true)] {
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "secretmem_windows::tests::a_failed_release_aborts",
            ])
            .env(CHILD, case)
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&child.stdout).contains("running 1 test"));
        assert_eq!(!child.status.success(), ends, "{case}: {}", child.status);
    }
}

#[test]
fn released_memory_is_free() {
    isolated_test("secretmem_windows::tests::released_memory_child", CHILD);
}

/// Alone in its process: no other thread takes the address again.
#[test]
#[ignore = "execute only in an isolated child"]
fn released_memory_child() {
    assert_eq!(std::env::var(CHILD).unwrap(), "1");
    let base = allocate(8 * MIB, true).unwrap();
    assert!(!is_free(base), "positive control");
    unmap(base, 8 * MIB);
    assert!(is_free(base));
}

/// Smallest working set of this process in bytes.
pub(crate) fn minimum() -> usize {
    working_set::tests::minimum()
}

/// Puts this process into a job with limits it cannot raise itself.
pub(crate) fn limit_process(flag: JOB_OBJECT_LIMIT) {
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = flag;
    limits.BasicLimitInformation.MinimumWorkingSetSize = MIB;
    limits.BasicLimitInformation.MaximumWorkingSetSize = 4 * MIB;
    limits.ProcessMemoryLimit = 32 * MIB;
    let size = u32::try_from(size_of_val(&limits)).unwrap();
    // SAFETY: New job without name; valid pointer to our own structure and its size; handle of this process.
    unsafe {
        let job = CreateJobObjectW(core::ptr::null(), core::ptr::null());
        assert!(!job.is_null());
        let class = JobObjectExtendedLimitInformation;
        let set = SetInformationJobObject(job, class, (&raw const limits).cast(), size);
        assert_ne!(set, 0);
        assert_ne!(AssignProcessToJobObject(job, GetCurrentProcess()), 0);
    }
}

#[test]
fn refused_memory_leaves_nothing_behind() {
    isolated_test("secretmem_windows::tests::refused_memory_child", CHILD);
}

#[test]
#[ignore = "execute only in an isolated child"]
fn refused_memory_child() {
    assert_eq!(std::env::var(CHILD).unwrap(), "1");
    unmap(allocate(64 * MIB, true).unwrap(), 64 * MIB);
    let before = minimum();
    limit_process(JOB_OBJECT_LIMIT_PROCESS_MEMORY);
    let error = allocate(64 * MIB, true).unwrap_err();
    // ERROR_COMMITMENT_LIMIT: `VirtualAlloc` has refused, not the working set.
    assert_eq!(error.raw_os_error(), Some(1455));
    assert_eq!(minimum(), before);
}

#[test]
fn memory_that_cannot_be_locked_is_refused() {
    isolated_test("secretmem_windows::tests::unlockable_memory_child", CHILD);
}

#[test]
#[ignore = "execute only in an isolated child"]
fn unlockable_memory_child() {
    assert_eq!(std::env::var(CHILD).unwrap(), "1");
    limit_process(JOB_OBJECT_LIMIT_WORKINGSET);
    let before = minimum();
    let error = allocate(16 * MIB, true).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::OutOfMemory);
    assert_eq!(minimum(), before);
}
