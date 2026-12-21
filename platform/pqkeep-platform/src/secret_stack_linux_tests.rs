//! DE: Deterministische Advice-Ablehnung und Ressourcenfreigabe. EN: Deterministic advice denial and resource release.
#![allow(clippy::unwrap_used, clippy::panic)]

use crate::secret_stack::{SecretStackError, run, run_probed};
use crate::secretmem_linux::{ADVICE_ADDRESS, DENY_ADVICE};
use std::process::Command;

#[test]
fn each_rejected_advice_refuses_job_and_discards_mapping() {
    for advice in [libc::MADV_DONTDUMP, libc::MADV_DONTFORK] {
        std::thread::spawn(move || {
            DENY_ADVICE.with(|deny| deny.set(Some(advice)));
            let mut ran = false;
            let result = run(64, || ran = true);
            DENY_ADVICE.with(|deny| deny.set(None));
            assert!(!ran, "sensitive callback executed after advice denial");
            match result {
                Err(SecretStackError::Map(err)) => {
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
    const CHILD: &str = "PQKEEP_411_FORK_POOL_CHILD";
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

/// DE: Der Geheimstack liegt außerhalb der Kernel-Direktabbildung (`memfd_secret`, #480): eine lokale Variable
/// ist über `/proc/self/mem` nicht lesbar; außerhalb des Geheimstacks schon (Positivkontrolle).
/// EN: The secret stack is outside the kernel direct map (`memfd_secret`, #480): a local is not readable through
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
