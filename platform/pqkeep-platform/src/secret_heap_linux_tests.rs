//! DE: Fehlgeschlagene Heap-Freigabe darf nicht stillschweigend erfolgreich sein.
//! EN: Failed heap release must never silently report success.
#![allow(clippy::unwrap_used)]

use super::Arena;
use std::process::Command;

#[test]
fn failed_heap_release_aborts() {
    const CHILD: &str = "PQKEEP_411_HEAP_RELEASE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        // SAFETY: This child must never create a core dump for an intentional abort.
        unsafe {
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            assert_eq!(libc::setrlimit(libc::RLIMIT_CORE, &raw const limit), 0);
        }
        let arena = Arena {
            base: std::ptr::without_provenance_mut(1),
            len: 4096,
        };
        drop(arena);
        return;
    }
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "secret_heap::imp::tests::failed_heap_release_aborts",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&child.stdout).contains("running 1 test"));
    assert!(
        !child.status.success(),
        "failed unlock/unmap was silently accepted"
    );
}
