//! Refusal without quota or descriptors and behaviour after `fork`. Limits are changed only in own child processes.

use super::*;
use crate::locked_memory::{is_locked, isolated_test, locked_kib};
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

const CHILD: &str = "SECRETRUN_BUFFER_CHILD";

fn limit(resource: Resource, current: u64) {
    let maximum = getrlimit(resource).maximum;
    let current = Some(current);
    setrlimit(resource, Rlimit { current, maximum }).unwrap();
}

#[test]
fn weaker_memory_needs_permission() {
    isolated_test("secret_buffer::tests::linux::weaker_memory_child", CHILD);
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
