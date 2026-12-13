//! DE: Native Freigabeverweigerung des Windows-Secret-Heap.
//! EN: Native Windows secret-heap release denial.
#![allow(clippy::unwrap_used)]

use super::Arena;
use std::process::Command;

#[test]
fn failed_heap_release_aborts() {
    const CHILD: &str = "PQKEEP_411_WINDOWS_HEAP_RELEASE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let arena = Arena {
            base: std::ptr::without_provenance_mut(1),
            len: 4096,
            _quota: crate::working_set::reserve(4096).unwrap(),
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
        "failed unlock/free was silently accepted"
    );
}
