//! A buffer made from memory of the call must not unlock that memory when it is dropped. One test per file: it changes
//! the descriptor limit of the process.
#![allow(clippy::unwrap_used)]

#[path = "common/locked.rs"]
mod locked_memory;

use locked_memory::{is_locked, locked_kib};
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use secretrun::{Limits, Public, SecretAlloc, SecretBytes, run};

#[global_allocator]
static ALLOC: SecretAlloc = SecretAlloc::system();

const LIMITS: Limits = Limits::kib(256, 1024);

/// Is the region locked before, after dropping a neighbouring buffer, and after dropping a buffer on the same pages?
fn buffers_in_the_region(page: usize) -> [bool; 3] {
    let value = vec![0x5A_u8; 3 * page];
    // The page after the first one lies completely in the block.
    let inner = value.as_ptr().addr() + page;
    let before = is_locked(inner);
    let Ok(neighbour) = SecretBytes::new(vec![0xA5_u8; 3 * page]) else {
        return [before, false, false];
    };
    let freed = neighbour.expose().as_ptr().addr() + page;
    drop(neighbour);
    let after_neighbour = is_locked(freed) && is_locked(inner);
    let created = SecretBytes::new(value).is_ok();
    [before, after_neighbour, created && is_locked(inner)]
}

#[test]
fn a_dropped_buffer_leaves_the_region_locked() {
    let page = rustix::param::page_size();
    // `memfd_secret` memory is never swapped and refuses `mlock`; a buffer in it needs no lock of its own.
    let secretmem = run(LIMITS, || SecretBytes::new(vec![0x5A_u8; 3 * page]).is_ok());

    // Without a free descriptor there is no `memfd_secret`, so the permitted `mlock` memory is used.
    let before = locked_kib();
    let files = getrlimit(Resource::Nofile);
    let none = Rlimit {
        current: Some(0),
        maximum: files.maximum,
    };
    std::thread::spawn(move || {
        setrlimit(Resource::Nofile, none).unwrap();
        assert!(run(LIMITS, || ()).is_err(), "memfd_secret still works");
        let mlock = run(LIMITS.allow_mlock(true), || {
            setrlimit(Resource::Nofile, files).unwrap();
            Public(buffers_in_the_region(page))
        });
        assert_eq!(
            (secretmem.unwrap(), mlock.unwrap()),
            (true, Public([true; 3]))
        );
    })
    .join()
    .unwrap();
    // Buffers, region and the stack of the thread are gone.
    assert_eq!(locked_kib(), before);
}
