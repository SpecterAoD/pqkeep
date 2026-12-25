#![allow(clippy::unwrap_used)]

use super::{PageLock, page_size};
use crate::locked_memory::is_locked;
use std::os::unix::process::ExitStatusExt;

const CHILD: &str = "SECRETRUN_PAGE_LOCK_CHILD";

#[test]
fn a_page_is_locked_until_the_drop() {
    let size = page_size();
    let buffer = vec![1u8; 3 * size];
    let page = buffer.as_ptr().addr().next_multiple_of(size);
    assert!(!is_locked(page));
    let lock = PageLock::new(page).unwrap();
    assert!(is_locked(page));
    drop(lock);
    assert!(!is_locked(page));
}

#[test]
fn an_unmapped_page_is_refused() {
    assert!(PageLock::new(0).is_none());
}

#[test]
fn a_failed_unlock_ends_the_process() {
    if std::env::var_os(CHILD).is_some() {
        rustix::process::setrlimit(
            rustix::process::Resource::Core,
            rustix::process::Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        )
        .unwrap();
        drop(PageLock { page: 0 });
        return;
    }
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "page_lock::tests::a_failed_unlock_ends_the_process",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert_eq!(child.status.signal(), Some(6), "{child:?}");
}
