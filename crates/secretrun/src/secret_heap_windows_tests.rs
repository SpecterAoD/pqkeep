//! The message before an abort, and regions only with permission.
#![allow(clippy::unwrap_used)]

use super::checked;
use crate::Error;
use crate::secret_heap::{abort_with, page_size, scope};
use std::process::Command;

#[test]
fn a_region_needs_permission() {
    let mut ran = false;
    let result = scope(64, false, || ran = true);
    assert!(matches!(result, Err(Error::Map(_))));
    assert!(!ran);
    assert!(scope(64, true, || ()).is_ok(), "positive control");
}

#[test]
fn the_page_size_is_known() {
    assert_eq!(page_size().unwrap(), 4096);
    for size in [4096, 1 << 16] {
        assert_eq!(checked(size).unwrap(), size as usize);
    }
    for invalid in [0, 2048, 3 * 2048, u32::MAX] {
        assert!(matches!(checked(invalid), Err(Error::Map(_))), "{invalid}");
    }
}

#[test]
fn an_abort_names_its_reason() {
    const CHILD: &str = "SECRETRUN_WINDOWS_ABORT_CHILD";
    if std::env::var_os(CHILD).is_some() {
        abort_with(b"reason of the abort\n");
    }
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "secret_heap::imp::tests::an_abort_names_its_reason",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    // `abort` ends a process with STATUS_STACK_BUFFER_OVERRUN.
    assert_eq!(
        child.status.code().map(i32::cast_unsigned),
        Some(0xC000_0409)
    );
    assert!(String::from_utf8_lossy(&child.stderr).contains("reason of the abort\n"));
}
