//! Guard zone, lock, fibers of the caller, thread variables and refusals.
#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use super::{GUARD, current_fiber};
use crate::Error;
use crate::locked_memory::{is_locked, isolated_test};
use crate::secret_stack::tests::run;
use crate::secretmem_windows::tests::{limit_process, minimum};
use core::ffi::c_void;
use std::hint::black_box;
use std::io::ErrorKind;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
use windows_sys::Win32::System::JobObjects::{
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_LIMIT_WORKINGSET,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_FREE, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_READWRITE, VirtualQuery,
};
use windows_sys::Win32::System::Threading::{
    CreateThread, GetCurrentThreadStackLimits, IsThreadAFiber, WaitForSingleObject,
};

const PAGE: usize = 4096;
const CHILD: &str = "SECRETRUN_WINDOWS_STACK_CHILD";

fn stack_limits() -> (usize, usize) {
    let (mut low, mut high) = (0, 0);
    // SAFETY: Valid pointers to our own variables.
    unsafe { GetCurrentThreadStackLimits(&raw mut low, &raw mut high) };
    (low, high)
}

fn region(address: usize) -> MEMORY_BASIC_INFORMATION {
    let mut info = MEMORY_BASIC_INFORMATION::default();
    let address = core::ptr::without_provenance(address);
    // SAFETY: Valid pointer to our own structure and its size.
    let size = unsafe { VirtualQuery(address, &raw mut info, size_of_val(&info)) };
    assert_eq!(size, size_of_val(&info));
    info
}

fn is_fiber() -> bool {
    // SAFETY: No preconditions.
    unsafe { IsThreadAFiber() != 0 }
}

#[test]
fn every_page_is_locked_above_an_inaccessible_zone() {
    let (low, _) = stack_limits();
    assert!(!is_locked((&raw const low).addr()), "negative control");
    for kib in [16, 64, 1024, 8192] {
        run(kib, || {
            let (low, high) = stack_limits();
            let start = high - kib * 1024;
            // The system may round up the reservation.
            assert!((GUARD..2 * GUARD).contains(&(start - low)));
            let guard = region(low);
            assert_eq!(guard.State, MEM_RESERVE);
            assert_eq!(guard.RegionSize, start - low);
            let stack = region(start);
            assert_eq!((stack.State, stack.Protect), (MEM_COMMIT, PAGE_READWRITE));
            assert_eq!(stack.RegionSize, high - start);
            assert!((start..high).step_by(PAGE).all(is_locked));
        })
        .unwrap();
    }
}

#[inline(never)]
fn recurse(depth: usize) -> u8 {
    let frame = black_box([1u8; 1024]);
    if depth == 0 {
        return frame[0];
    }
    recurse(depth - 1).wrapping_add(black_box(&frame)[1])
}

/// Each case but the control leaves the stack, which must end the process at once.
#[test]
fn leaving_the_stack_ends_the_process() {
    const ACCESS_VIOLATION: u32 = 0xC000_0005;
    if let Ok(case) = std::env::var(CHILD) {
        run(64, || match case.as_str() {
            "recursion" => drop(black_box(recurse(1000))),
            "jump" => {
                let local = 0u8;
                // As code without stack probes does: far below, past all pages in between.
                let below = (&raw const local).wrapping_sub(900 * 1024).cast_mut();
                // SAFETY: Inside the inaccessible zone; the access ends this child process.
                unsafe { below.write_volatile(1) };
            }
            _ => assert_ne!(black_box(recurse(10)), 0),
        })
        .unwrap();
        return;
    }
    for (case, code) in [
        ("control", 0),
        ("recursion", ACCESS_VIOLATION),
        ("jump", ACCESS_VIOLATION),
    ] {
        let name = "secret_stack::imp::tests::leaving_the_stack_ends_the_process";
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name])
            .env(CHILD, case)
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&child.stdout).contains("running 1 test"));
        let found = child.status.code().unwrap().cast_unsigned();
        assert_eq!(found, code, "{case}: {found:#x}");
    }
}

#[test]
fn the_thread_is_an_ordinary_one_again() {
    std::thread::spawn(|| {
        assert!(!is_fiber());
        let limits = stack_limits();
        assert!(run(64, is_fiber).unwrap());
        assert!(!is_fiber());
        let panicked = catch_unwind(AssertUnwindSafe(|| run(64, || panic!("test panic"))));
        assert!(panicked.is_err());
        assert!(!is_fiber());
        assert_eq!(stack_limits(), limits);
    })
    .join()
    .unwrap();
}

#[test]
fn a_thread_that_is_a_fiber_stays_one() {
    run(64, || {
        let (fiber, limits) = (current_fiber(), stack_limits());
        assert_ne!(run(64, current_fiber).unwrap(), fiber);
        assert!(is_fiber());
        assert_eq!((current_fiber(), stack_limits()), (fiber, limits));
    })
    .unwrap();
}

static DROPPED: AtomicUsize = AtomicUsize::new(0);

struct Variable;

impl Drop for Variable {
    fn drop(&mut self) {
        DROPPED.fetch_add(1, Ordering::SeqCst);
    }
}

std::thread_local!(static VARIABLE: Variable = const { Variable });

unsafe extern "system" fn thread(after_run: *mut c_void) -> u32 {
    let done = run(64, || VARIABLE.with(|_| ())).is_ok();
    // SAFETY: The test passes its own variable and waits for this thread.
    let after_run = unsafe { &*after_run.cast::<AtomicUsize>() };
    after_run.store(DROPPED.load(Ordering::SeqCst), Ordering::SeqCst);
    u32::from(done)
}

/// A thread the standard library did not start, so that the variable used in the call is its first one.
#[test]
fn a_thread_variable_first_used_inside_is_dropped_with_the_thread() {
    let after_run = AtomicUsize::new(usize::MAX);
    let data = (&raw const after_run).cast();
    // SAFETY: `thread` has the required form, `after_run` outlives it, and the handle is our own.
    unsafe {
        let none = core::ptr::null();
        let handle = CreateThread(none, 0, Some(thread), data, 0, core::ptr::null_mut());
        assert!(!handle.is_null());
        assert_eq!(WaitForSingleObject(handle, 30_000), WAIT_OBJECT_0);
        CloseHandle(handle);
    }
    assert_eq!(after_run.into_inner(), 0, "dropped with the fiber");
    assert_eq!(DROPPED.load(Ordering::SeqCst), 1);
}

#[test]
fn nothing_stays_behind() {
    isolated_test("secret_stack::imp::tests::release_child", CHILD);
}

/// Alone in its process: no other thread takes the address again or changes the limits.
#[test]
#[ignore = "execute only in an isolated child"]
fn release_child() {
    assert_eq!(std::env::var(CHILD).unwrap(), "1");
    let before = minimum();
    let (low, during) = run(8192, || (stack_limits().0, minimum())).unwrap();
    assert!(during >= before + (8 << 20), "positive control");
    assert_eq!(minimum(), before);
    assert_eq!(region(low).State, MEM_FREE);
    let panicked = catch_unwind(AssertUnwindSafe(|| run(8192, || panic!("test panic"))));
    assert!(panicked.is_err());
    assert_eq!(minimum(), before);
    for _ in 0..2000 {
        run(64, || ()).unwrap();
    }
    assert_eq!(minimum(), before);
}

#[test]
fn without_permission_nothing_runs() {
    let mut ran = false;
    let error = crate::secret_stack::run(64, false, || ran = true).unwrap_err();
    assert!(matches!(error, Error::Map(e) if e.kind() == ErrorKind::Unsupported));
    assert!(!ran);
}

#[test]
fn a_refused_stack_leaves_nothing_behind() {
    isolated_test("secret_stack::imp::tests::refused_memory_child", CHILD);
    isolated_test("secret_stack::imp::tests::refused_lock_child", CHILD);
}

#[test]
#[ignore = "execute only in an isolated child"]
fn refused_memory_child() {
    assert_eq!(std::env::var(CHILD).unwrap(), "1");
    run(8192, || ()).unwrap();
    let before = minimum();
    limit_process(JOB_OBJECT_LIMIT_PROCESS_MEMORY);
    // Together more than the job allows; each call has its stack while the next one starts.
    let error = nested(8).unwrap_err();
    assert!(matches!(error, Error::Map(_)), "{error}");
    assert_eq!(minimum(), before);
    assert!(!is_fiber());
}

fn nested(depth: usize) -> Result<(), Error> {
    match depth {
        0 => Ok(()),
        _ => run(8192, || nested(depth - 1))?,
    }
}

#[test]
#[ignore = "execute only in an isolated child"]
fn refused_lock_child() {
    assert_eq!(std::env::var(CHILD).unwrap(), "1");
    limit_process(JOB_OBJECT_LIMIT_WORKINGSET);
    let before = minimum();
    let mut ran = false;
    let error = run(8192, || ran = true).unwrap_err();
    assert!(matches!(error, Error::Lock(_)), "{error}");
    assert!(!ran);
    assert_eq!(minimum(), before);
    assert!(!is_fiber());
}
