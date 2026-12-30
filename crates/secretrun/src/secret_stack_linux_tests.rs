//! Deterministic advice denial and resource release.
#![allow(clippy::unwrap_used, clippy::panic)]

use super::{SIGNAL_POOL, signals};
use crate::Error;
use crate::secret_stack::tests::{run, run_probed};
use crate::secretmem_linux::{ADVICE_ADDRESS, DENY_ADVICE};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::process::Command;

/// Runs alone in a child process: a parallel test thread may map the address again right after its release.
#[test]
fn each_rejected_advice_refuses_job_and_discards_mapping() {
    const CHILD: &str = "SECRETRUN_ADVICE_DENIAL_CHILD";
    if std::env::var_os(CHILD).is_some() {
        check_rejected_advice();
        return;
    }
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "secret_stack::imp::tests::each_rejected_advice_refuses_job_and_discards_mapping",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&child.stdout).contains("running 1 test"));
    assert!(
        child.status.success(),
        "advice denial test failed: {child:?}"
    );
}

fn check_rejected_advice() {
    for advice in [libc::MADV_DONTDUMP, libc::MADV_DONTFORK] {
        std::thread::spawn(move || {
            DENY_ADVICE.with(|deny| deny.set(Some(advice)));
            let mut ran = false;
            let result = run(64, || ran = true);
            DENY_ADVICE.with(|deny| deny.set(None));
            assert!(!ran, "sensitive callback executed after advice denial");
            match result {
                Err(Error::Map(err)) => {
                    assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
                }
                other => panic!("expected original advice error, got {other:?}"),
            }
            let address = ADVICE_ADDRESS.with(std::cell::Cell::get);
            assert_ne!(address, 0, "advice denial was not exercised");
            let mut resident = 0u8;
            // SAFETY: mincore checks whether the former page is still mapped; it does not dereference it.
            let mapped = unsafe { libc::mincore(address as *mut _, 4096, &raw mut resident) };
            assert_eq!(mapped, -1, "failed stack mapping was retained");
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ENOMEM)
            );
            let (_, probe) = run_probed(64, || 1).unwrap();
            assert!(probe.fresh, "rejected stack was pooled");
            assert!(probe.clean);
        })
        .join()
        .unwrap();
    }
}

#[test]
fn a_forked_child_never_reuses_the_parents_unlocked_pool() {
    const CHILD: &str = "SECRETRUN_411_FORK_POOL_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let (_, initial) = run_probed(64, || 1).unwrap();
        assert!(initial.fresh);
        // SAFETY: This isolated test process has one test thread; the child exits via _exit.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork measurement failed");
        if pid == 0 {
            let fresh = run_probed(64, || 1).is_ok_and(|(_, probe)| probe.fresh);
            // SAFETY: The fork child cannot safely unwind through the test harness.
            unsafe { libc::_exit(i32::from(!fresh)) };
        }
        let mut status = 0;
        // SAFETY: pid is a child returned by fork and status is writable.
        assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0, "child reused inherited stack");
        return;
    }
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "secret_stack::imp::tests::a_forked_child_never_reuses_the_parents_unlocked_pool",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&child.stdout).contains("running 1 test"));
    assert!(
        child.status.success(),
        "forked-child pool test failed: {child:?}"
    );
}

/// In the child the usable part is a hole. An unrelated mapping landing there survives discarding the inherited
/// pool (only the inherited guard zone is released).
#[test]
fn discarding_an_inherited_pool_keeps_a_mapping_in_the_childs_hole() {
    const CHILD: &str = "SECRETRUN_480_FORK_HOLE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        run(64, || ()).unwrap();
        let (guard, usable, len) = super::POOL.with(|pool| {
            let pool = pool.borrow();
            let stack = pool.as_ref().unwrap();
            (stack.map, stack.base(), stack.usable)
        });
        // SAFETY: This isolated test process has one test thread; the child exits via _exit.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork measurement failed");
        if pid == 0 {
            // SAFETY: MAP_FIXED_NOREPLACE never replaces a mapping; the child cannot unwind through the harness.
            unsafe { libc::_exit(check_hole(guard, usable, len)) };
        }
        let mut status = 0;
        // SAFETY: pid is a child returned by fork and status is writable.
        assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status), "child died: {status:#x}");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "1: no hole, 2: guard zone leaked, 3: foreign mapping destroyed, 4: run failed, 5: content changed"
        );
        return;
    }
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "secret_stack::imp::tests::discarding_an_inherited_pool_keeps_a_mapping_in_the_childs_hole",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&child.stdout).contains("running 1 test"));
    assert!(child.status.success(), "fork hole test failed: {child:?}");
}

/// Runs in the child; returns the exit code.
unsafe fn check_hole(guard: *mut u8, usable: *mut u8, len: usize) -> i32 {
    let is_mapped = |at: *mut u8| {
        let mut resident = 0u8;
        // SAFETY: mincore only queries the mapping of one page; it does not dereference it.
        unsafe { libc::mincore(at.cast(), 1, &raw mut resident) == 0 }
    };
    // SAFETY: MAP_FIXED_NOREPLACE fails instead of replacing an existing mapping.
    let foreign = unsafe {
        libc::mmap(
            usable.cast(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
            -1,
            0,
        )
    };
    if foreign != usable.cast() {
        return 1;
    }
    // SAFETY: The mapping was just created here and is writable.
    unsafe { usable.write_volatile(0x42) };
    // Check before any new
    // mapping, which could take the guard's address.
    drop(super::POOL.with(|pool| pool.borrow_mut().take()));
    if is_mapped(guard) {
        return 2;
    }
    if !is_mapped(usable) {
        return 3;
    }
    if run(64, || ()).is_err() {
        return 4;
    }
    // SAFETY: The page is still mapped (checked above); `run` never replaces a mapping it does not own.
    if unsafe { usable.read_volatile() } == 0x42 {
        0
    } else {
        5
    }
}

/// The secret stack is outside the kernel direct map (`memfd_secret`, #480): a local is not readable through
/// `/proc/self/mem`; outside the secret stack it is (positive control).
#[test]
fn the_secret_stack_cannot_be_read_through_proc_self_mem() {
    fn read_local() -> std::io::Result<Vec<u8>> {
        use std::io::{Read, Seek, SeekFrom};
        let local = std::hint::black_box([0x5au8; 64]);
        let mut file = std::fs::File::open("/proc/self/mem")?;
        file.seek(SeekFrom::Start(local.as_ptr().addr() as u64))?;
        let mut out = vec![0u8; 64];
        file.read_exact(&mut out)?;
        std::hint::black_box(&local);
        Ok(out)
    }
    assert_eq!(
        read_local().unwrap(),
        [0x5au8; 64],
        "positive control on the normal stack"
    );
    let inside = run(64, read_local).unwrap();
    assert!(
        inside.is_err(),
        "secret stack readable through /proc/self/mem: {inside:?}"
    );
}

/// What a signal handler leaves on its stack, for example saved registers (#634).
#[test]
fn the_signal_stack_is_wiped_after_the_call_and_after_a_panic() {
    extern "C" fn nothing(_: libc::c_int) {}
    // SAFETY: The zeroed `sigaction` is valid; the handler does nothing. By default the signal is ignored.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = nothing as *const () as usize;
        action.sa_flags = libc::SA_ONSTACK;
        let result = libc::sigaction(libc::SIGWINCH, &raw const action, std::ptr::null_mut());
        assert_eq!(result, 0);
    }
    for panics in [false, true] {
        let call = || {
            let own = signals::current().unwrap().unwrap();
            // SAFETY: Has no failure mode; the handler is installed.
            unsafe { libc::raise(libc::SIGWINCH) };
            if panics {
                resume_unwind(Box::new(()));
            }
            own.ss_sp.addr()
        };
        let result = catch_unwind(AssertUnwindSafe(|| run(64, call).unwrap()));
        assert_eq!(result.is_err(), panics);
        SIGNAL_POOL.with_borrow(|pool| {
            let own = pool.as_ref().unwrap();
            assert!(result.is_err() || result.is_ok_and(|start| start == own.base().addr()));
            assert!(own.is_clean(), "panics: {panics}");
        });
    }
}
