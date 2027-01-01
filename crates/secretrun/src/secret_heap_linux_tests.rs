//! Failed heap release must never silently report success.
#![allow(clippy::unwrap_used, clippy::panic)]

use super::FAKE_PAGE_SIZE;
use crate::Error;
use crate::secret_heap::arena::Arena;
use crate::secret_heap::tests::scope;
use std::process::Command;

#[test]
fn failed_heap_release_aborts() {
    const CHILD: &str = "SECRETRUN_411_HEAP_RELEASE_CHILD";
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

#[test]
fn unavailable_page_size_refuses_private_operation() {
    let mut ran = false;
    // Failure, zero, too small, no power of two.
    for size in [-1, 0, 2048, 12_288] {
        FAKE_PAGE_SIZE.set(Some(size));
        let heap = scope(64, || ran = true);
        let stack = crate::secret_stack::tests::run(64, || ran = true);
        FAKE_PAGE_SIZE.set(None);
        for result in [heap, stack] {
            let Err(Error::Map(error)) = result else {
                panic!("page size {size}: {result:?}");
            };
            let cause = (size <= 0).then_some(libc::EINVAL);
            assert_eq!(error.raw_os_error(), cause, "page size {size}");
        }
    }
    assert!(!ran, "private work ran with a guessed page size");
    assert!(scope(64, || ()).is_ok(), "positive control");
}

/// Reads `len` bytes at `address` through `/proc/self/mem` (how a ptrace-capable process reads).
fn read_through_proc(address: usize, len: usize) -> std::io::Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open("/proc/self/mem")?;
    file.seek(SeekFrom::Start(address as u64))?;
    let mut out = vec![0u8; len];
    file.read_exact(&mut out)?;
    Ok(out)
}

/// The region is outside the kernel direct map (`memfd_secret`, #480): reading through `/proc/self/mem`
/// fails; ordinary memory stays readable that way (positive control).
#[test]
fn the_region_cannot_be_read_through_proc_self_mem() {
    let control = vec![0x5au8; 64];
    let seen = read_through_proc(control.as_ptr().addr(), 64).unwrap();
    assert_eq!(
        seen, control,
        "positive control: ordinary memory is readable"
    );
    let arena = Arena::new(64 * 1024, false).unwrap();
    // SAFETY: Our own region of 64 KiB, just created.
    unsafe { arena.base().write_bytes(0x5a, 64) };
    let read = read_through_proc(arena.base().addr(), 64);
    assert!(
        read.is_err(),
        "secret region readable through /proc/self/mem: {read:?}"
    );
}
