//! DE: Fehlgeschlagene Heap-Freigabe darf nicht stillschweigend erfolgreich sein.
//! EN: Failed heap release must never silently report success.
#![allow(clippy::unwrap_used)]

use super::{Arena, DENY_PAGE_SIZE};
use crate::secret_heap::{SecretHeapError, scope};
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
    DENY_PAGE_SIZE.with(|deny| deny.set(true));
    let mut ran = false;
    let result = scope(64, || ran = true);
    DENY_PAGE_SIZE.with(|deny| deny.set(false));
    assert!(!ran, "private work ran with a guessed page size");
    assert!(matches!(result, Err(SecretHeapError::Map(_))));
}

/// DE: Liest `len` Bytes an `address` über `/proc/self/mem` (so liest auch ein Prozess mit ptrace-Rechten).
/// EN: Reads `len` bytes at `address` through `/proc/self/mem` (how a ptrace-capable process reads).
fn read_through_proc(address: usize, len: usize) -> std::io::Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open("/proc/self/mem")?;
    file.seek(SeekFrom::Start(address as u64))?;
    let mut out = vec![0u8; len];
    file.read_exact(&mut out)?;
    Ok(out)
}

/// DE: Der Bereich liegt außerhalb der Kernel-Direktabbildung (`memfd_secret`, #480): Lesen über
/// `/proc/self/mem` scheitert; normaler Speicher bleibt so lesbar (Positivkontrolle).
/// EN: The region is outside the kernel direct map (`memfd_secret`, #480): reading through `/proc/self/mem`
/// fails; ordinary memory stays readable that way (positive control).
#[test]
fn the_region_cannot_be_read_through_proc_self_mem() {
    let control = vec![0x5au8; 64];
    let seen = read_through_proc(control.as_ptr().addr(), 64).unwrap();
    assert_eq!(
        seen, control,
        "positive control: ordinary memory is readable"
    );
    let arena = Arena::new(64 * 1024).unwrap();
    // SAFETY: Eigener, eben angelegter Bereich von 64 KiB.
    unsafe { arena.base().write_bytes(0x5a, 64) };
    let read = read_through_proc(arena.base().addr(), 64);
    assert!(
        read.is_err(),
        "secret region readable through /proc/self/mem: {read:?}"
    );
}
