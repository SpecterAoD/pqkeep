//! Contents, limits, release and refusal of the buffers. Limits and descriptors are changed only in own child processes.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::locked_memory::{is_locked, isolated_test, locked, locked_kib};
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use std::cell::Cell;

const CHILD: &str = "SECRETRUN_BUFFER_CHILD";

std::thread_local! {
    /// Bytes that were not zero just before the last buffer of this thread was unmapped.
    static LEFT: Cell<Option<usize>> = const { Cell::new(None) };
}

pub(super) fn before_unmap<T>(buffer: &SecretWorkspace<T>) {
    // SAFETY: The mapping still exists, is initialized completely and nothing else uses it.
    let bytes = unsafe { core::slice::from_raw_parts(buffer.map.as_ptr(), buffer.size) };
    LEFT.set(Some(bytes.iter().filter(|byte| **byte != 0).count()));
}

/// Same shape as an Argon2 block.
#[derive(Clone, Copy)]
#[repr(align(64))]
struct Block([u64; 128]);

impl Default for Block {
    fn default() -> Self {
        Self([3; 128])
    }
}

/// All bytes of the mapping, also those behind the elements.
fn nonzero<T>(buffer: &SecretWorkspace<T>) -> usize {
    before_unmap(buffer);
    LEFT.take().unwrap()
}

#[test]
fn elements_are_set_to_the_default_aligned_and_stay_in_place() {
    let mut blocks = SecretWorkspace::<Block>::zeroed(9).unwrap();
    assert_eq!(blocks.len(), 9);
    assert!(blocks.expose().iter().all(|b| b.0 == [3; 128]));
    locked(blocks.expose());
    let address = blocks.expose().as_ptr();
    assert_eq!(address.addr() % 64, 0);
    blocks.expose_mut()[8].0.fill(17);
    let moved = Box::new(blocks);
    assert_eq!(moved.expose().as_ptr(), address);
    assert_eq!(moved.expose()[8].0, [17; 128]);
    assert_eq!(moved.expose()[7].0, [3; 128]);
}

#[test]
fn a_copy_has_the_bytes_of_its_source() {
    let source: Vec<u8> = (0..=255).cycle().take(3 * 4096 + 5).collect();
    let bytes = SecretBytes::from_slice(&source).unwrap();
    assert!(!bytes.is_empty());
    assert_eq!(bytes.expose(), source);
    locked(bytes.expose());
}

#[test]
fn an_empty_buffer_is_valid() {
    let mut bytes = SecretBytes::from_slice(&[]).unwrap();
    assert!(bytes.is_empty());
    assert_eq!(bytes.expose_mut(), b"");
    bytes.truncate(3);
    bytes.zeroize();
    assert_eq!(bytes.len(), 0);
}

#[test]
fn shortening_overwrites_the_rest_and_keeps_the_beginning() {
    let mut bytes = SecretBytes::from_slice(&[0xFF; 100]).unwrap();
    bytes.truncate(100);
    bytes.truncate(101);
    // The length itself is one more byte that is not zero.
    assert_eq!((bytes.len(), nonzero(&bytes)), (100, 101));
    bytes.truncate(40);
    assert_eq!(bytes.expose(), &[0xFF; 40]);
    assert_eq!(nonzero(&bytes), 41);

    let mut numbers = SecretWorkspace::<u64>::from_slice(&[u64::MAX; 10]).unwrap();
    numbers.truncate(2);
    assert_eq!(numbers.expose(), &[u64::MAX; 2]);
    assert_eq!(nonzero(&numbers), 17);
}

#[test]
fn shortening_writes_nothing_behind_the_old_end() {
    let mut bytes = SecretBytes::from_slice(&[0xFF; 100]).unwrap();
    // SAFETY: The first byte behind the elements still lies in the mapping, which only this test uses.
    let behind = unsafe { bytes.expose_mut().as_mut_ptr().add(100) };
    // SAFETY: As above.
    unsafe { behind.write(0xA5) };
    bytes.truncate(40);
    // SAFETY: As above.
    assert_eq!(unsafe { behind.read() }, 0xA5);
    assert_eq!(nonzero(&bytes), 42);
}

#[test]
fn wiping_empties_the_buffer_and_dropping_wipes_before_the_release() {
    let mut bytes = SecretBytes::from_slice(&[7; 5000]).unwrap();
    assert_eq!(nonzero(&bytes), 5002, "positive control");
    bytes.zeroize();
    assert_eq!((bytes.len(), nonzero(&bytes)), (0, 0));

    let bytes = SecretBytes::from_slice(&[7; 5000]).unwrap();
    drop(bytes);
    assert_eq!(LEFT.take(), Some(0));
}

#[test]
fn sizes_that_overflow_are_refused() {
    for len in [usize::MAX, usize::MAX - 8, isize::MAX as usize] {
        assert_eq!(SecretBytes::zeroed(len).err(), Some(LockError));
    }
    let blocks = SecretWorkspace::<Block>::zeroed(usize::MAX / 1024 + 1);
    assert_eq!(blocks.err(), Some(LockError));
}

fn limit(resource: Resource, current: u64) {
    let maximum = getrlimit(resource).maximum;
    let current = Some(current);
    setrlimit(resource, Rlimit { current, maximum }).unwrap();
}

#[test]
fn weaker_memory_needs_permission() {
    isolated_test("secret_buffer::tests::weaker_memory_child", CHILD);
}

#[test]
#[ignore = "execute only in an isolated child"]
fn weaker_memory_child() {
    assert_eq!(std::env::var(CHILD).unwrap(), "1");
    let mut kept = SecretBytes::from_slice(&[5; 32]).unwrap();
    let before = locked_kib();
    let files = getrlimit(Resource::Nofile);
    // Without a free descriptor there is no `memfd_secret`.
    limit(Resource::Nofile, 0);
    let refused = SecretBytes::zeroed(32).err();
    let refused_copy = SecretBytes::from_slice(&[1; 32]).err();
    let weaker = SecretBytes::zeroed_allow_mlock(32, true);
    setrlimit(Resource::Nofile, files).unwrap();
    assert_eq!((refused, refused_copy), (Some(LockError), Some(LockError)));
    let weaker = weaker.unwrap();
    assert!(!is_locked(weaker.expose().as_ptr().addr()), "not secretmem");
    let page = crate::secret_heap::page_size().unwrap() as u64 / 1024;
    assert_eq!(locked_kib(), before + page);
    drop(weaker);
    assert_eq!(locked_kib(), before);

    // With permission, `memfd_secret` is still preferred.
    locked(SecretBytes::zeroed_allow_mlock(32, true).unwrap().expose());

    // Without quota there is none of both; an existing buffer stays usable.
    limit(Resource::Memlock, 0);
    assert_eq!(SecretBytes::zeroed(0).err(), Some(LockError));
    // Root may lock without quota.
    if !rustix::process::geteuid().is_root() {
        let weaker = SecretBytes::zeroed_allow_mlock(32, true);
        assert_eq!(weaker.err(), Some(LockError));
    }
    kept.expose_mut()[0] = 6;
    assert_eq!(kept.expose()[..2], [6, 5]);
}

/// Exit status of a forked child that runs `case`.
fn forked(case: impl FnOnce()) -> libc::c_int {
    // SAFETY: The child only runs `case`, which neither allocates nor takes locks, and ends with `_exit` or a signal.
    unsafe {
        let child = libc::fork();
        assert!(child >= 0);
        if child == 0 {
            case();
            libc::_exit(0);
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(child, &raw mut status, 0), child);
        status
    }
}

#[test]
fn a_forked_child_ends_on_access_and_may_drop_the_buffer() {
    let mut bytes = SecretBytes::from_slice(&[9; 32]).unwrap();
    let aborted = |status| libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGABRT;
    assert!(aborted(forked(|| {
        core::hint::black_box(bytes.expose());
    })));
    assert!(aborted(forked(|| bytes.expose_mut()[0] = 1)));
    assert!(aborted(forked(|| bytes.zeroize())));
    // SAFETY: Only the copy of the record in the child is dropped; the one of this process stays valid.
    let status = forked(|| unsafe { core::ptr::drop_in_place(&raw mut bytes) });
    assert_eq!(status, 0);
    assert_eq!(bytes.expose(), &[9; 32]);
}
