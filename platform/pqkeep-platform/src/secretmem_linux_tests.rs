//! DE: secretmem-Kontingent (#480): ein zu kleines `RLIMIT_MEMLOCK` oder ein von anderen Bereichen belegtes
//! Kontingent ergibt einen Fehler, keinen Absturz (SIGBUS). Läuft je Fall in einem Kindprozess mit herabgesetztem
//! Limit (Herabsetzen darf jeder Prozess; PQKeep hebt nie an).
//! EN: secretmem quota (#480): a too small `RLIMIT_MEMLOCK` or a quota taken by other regions gives an error,
//! not a crash (SIGBUS). Each case runs in a child process with a lowered limit.
#![allow(clippy::unwrap_used)]

use std::process::Command;

const CHILD: &str = "PQKEEP_480_QUOTA_CHILD";
const MIB: usize = 1024 * 1024;

fn lower_limits(memlock: usize) {
    let lock = libc::rlimit {
        rlim_cur: memlock as libc::rlim_t,
        rlim_max: libc::RLIM_INFINITY,
    };
    let core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: Gültige Strukturen; nur Absenken der eigenen Grenzen in diesem Kindprozess.
    unsafe {
        assert_eq!(libc::setrlimit(libc::RLIMIT_CORE, &raw const core), 0);
        let mut current = std::mem::zeroed::<libc::rlimit>();
        assert_eq!(libc::getrlimit(libc::RLIMIT_MEMLOCK, &raw mut current), 0);
        let lowered = libc::rlimit {
            rlim_max: current.rlim_max,
            ..lock
        };
        assert_eq!(libc::setrlimit(libc::RLIMIT_MEMLOCK, &raw const lowered), 0);
    }
}

/// DE: Führt `case` in einem Kindprozess aus; das Kind meldet über den Exit-Code, ob ein Fehler kam.
/// EN: Runs `case` in a child; the child reports through its exit code whether an error came back.
fn in_child(name: &str, case: fn() -> bool) -> Option<i32> {
    if std::env::var_os(CHILD).is_some_and(|v| v == name) {
        std::process::exit(i32::from(!case()));
    }
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("secretmem_linux::tests::{name}"),
            "--test-threads=1",
        ])
        .env(CHILD, name)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&child.stdout).contains("running 1 test"));
    child.status.code()
}

fn refused(len: usize) -> bool {
    match super::map(len, None) {
        Ok(base) => {
            super::unmap(base, len);
            false
        }
        Err(error) => error.kind() == std::io::ErrorKind::OutOfMemory,
    }
}

#[test]
fn a_region_larger_than_the_limit_is_refused_without_a_crash() {
    let code = in_child(
        "a_region_larger_than_the_limit_is_refused_without_a_crash",
        || {
            lower_limits(8 * MIB);
            assert!(!refused(4 * MIB), "positive control: 4 MiB fit");
            refused(16 * MIB)
        },
    );
    assert_eq!(code, Some(0), "crash (None) or region accepted (1)");
}

#[test]
fn a_quota_taken_by_other_regions_is_refused_without_a_crash() {
    let code = in_child(
        "a_quota_taken_by_other_regions_is_refused_without_a_crash",
        || {
            lower_limits(8 * MIB);
            let held = super::map(6 * MIB, None).unwrap();
            let result = refused(4 * MIB);
            super::unmap(held, 6 * MIB);
            result && !refused(4 * MIB)
        },
    );
    assert_eq!(code, Some(0), "crash (None) or region accepted (1)");
}
