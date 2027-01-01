//! Secret stack (#383): after a call through the secret stack, no copy of the key stays on the calling thread's
//! stack (controls: a key kept live during measurement, and the same call without the secret stack), and an undersized
//! stack ends abruptly instead of silently.
#![cfg(target_os = "linux")]
// Tests may use unwrap/expect.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation
)]

mod common;

use common::key_search::{KeyHits, deep, key_hits, key_needles, on_cleared_stack};
use common::residue::{StackProbe, inverted};
use secretrun::{Limits, Public, SecretBytes, run};
use std::cell::RefCell;
use std::hint::black_box;
use std::os::unix::process::ExitStatusExt;
use std::sync::mpsc;

const PATTERN: usize = 16;
const CHILD: &str = "SECRETRUN_SECRET_STACK_CHILD";

/// Deliberately leaves the key in its own stack frame (kept in memory by `black_box`, like a provider with stack temporaries) –
/// so the control does not depend on what the library itself leaves on the stack.
#[inline(never)]
fn plant_key(key: &[u8; 32]) {
    let mut slot = [0u8; 256];
    slot[..key.len()].copy_from_slice(key);
    black_box(&mut slot);
}

fn key_byte(i: usize) -> u8 {
    0xC0 ^ (i as u8).wrapping_mul(7)
}

/// The key is created inside the call so it never lives on the caller's stack.
#[inline(never)]
fn with_fresh_key<R>(f: impl FnOnce(&[u8; 32]) -> R) -> R {
    let mut key: [u8; 32] = std::array::from_fn(key_byte);
    plant_key(&key);
    let result = f(black_box(&key));
    // The control measures a live frame, not accidentally surviving residue.
    black_box(&mut key);
    result
}

/// Direct AES-GCM computation without the secret stack, as a real workload that leaves copies of its key.
fn seal_with_key(key: &[u8; 32]) -> usize {
    use aes_gcm::Aes256Gcm;
    use aes_gcm::aead::{AeadInOut, KeyInit};
    let gcm = Aes256Gcm::new(black_box(key).into());
    let mut buf = *b"plaintext";
    let tag = gcm
        .encrypt_inout_detached(&[0u8; 12].into(), b"aad", (&mut buf[..]).into())
        .expect("encrypt");
    black_box(&buf);
    buf.len() + tag.len()
}

fn seal_with_fresh_key() -> usize {
    with_fresh_key(seal_with_key)
}

/// What stays of the key on the stack of a fresh thread after `work` has returned.
fn left_after(work: fn() -> usize) -> KeyHits {
    // The patterns are created on this thread, not on the one that is searched.
    let needles = key_needles(key_byte);
    on_cleared_stack(move || {
        let mut probe = StackProbe::new();
        assert!(deep(6, work) > 0);
        key_hits(&probe.count_each(&needles))
    })
}

#[test]
fn no_key_copy_stays_on_the_callers_stack() {
    let left = left_after(|| {
        run(Limits::kib(64, 64), (), |()| {
            Public(black_box(seal_with_fresh_key()))
        })
        .expect("secret stack")
        .0
    });
    assert_eq!(
        left,
        KeyHits::default(),
        "a key copy stayed on the caller's stack"
    );
    // The same work without `run`: its frames are released when the search starts, as above.
    let left = left_after(seal_with_fresh_key);
    assert_eq!(left.seen(), [true; 3], "released control: {left:?}");

    let needles = key_needles(key_byte);
    on_cleared_stack(move || {
        let mut probe = StackProbe::new();
        // Measure after AEAD inside the live key frame; scanning cannot overwrite it.
        let live = deep(6, || {
            with_fresh_key(|key| {
                black_box(seal_with_key(key));
                assert!(
                    key[..PATTERN]
                        .iter()
                        .zip(&needles[0])
                        .all(|(byte, expected)| !byte == *expected),
                    "live control or inverted needle changed"
                );
                probe.assert_covers(key);
                key_hits(&probe.count_each(&needles))
            })
        });
        assert_eq!(live.seen(), [true; 3], "live control: {live:?}");
    });
}

#[test]
fn a_result_written_into_a_buffer_leaves_no_copy_on_the_callers_stack() {
    let needles = key_needles(key_byte);
    let returned = needles.clone();
    on_cleared_stack(move || {
        let mut out = SecretBytes::zeroed(32).unwrap();
        let mut probe = StackProbe::new();
        deep(6, || {
            run(Limits::kib(64, 64), &mut out, |out| {
                with_fresh_key(|key| out.expose_mut().copy_from_slice(key));
            })
            .expect("secret stack");
        });
        assert_eq!(inverted(&out.expose()[..PATTERN]), needles[0], "result");
        let left = key_hits(&probe.count_each(&needles));
        assert_eq!(left, KeyHits::default(), "copy on the caller's stack");
    });
    // The same result, wrongly marked as public, lies on the caller's stack.
    on_cleared_stack(move || {
        let mut probe = StackProbe::new();
        let left = deep(6, || {
            let Public(key) = run(Limits::kib(64, 64), (), |()| {
                with_fresh_key(|key| Public(*key))
            })
            .unwrap();
            black_box(&key);
            key_hits(&probe.count_each(&returned))
        });
        assert_eq!(left.seen(), [true; 3], "the returned key was not found");
    });
}

#[allow(clippy::unnecessary_wraps)]
fn recurse(depth: usize) -> usize {
    let mut frame = [0u8; 1024];
    frame[depth % 1024] = black_box(depth as u8);
    black_box(&mut frame);
    let inner = if depth == 0 {
        0
    } else {
        recurse(black_box(depth - 1))
    };
    inner + usize::from(frame[(depth + 1) % 1024]) + usize::from(black_box(frame[depth % 1024]))
}

#[test]
fn overflow_ends_abruptly_in_a_child_process() {
    if std::env::var_os(CHILD).is_some() {
        // Child process: 16 KiB stack, 1000 frames of 1 KiB each; must end at the guard zone.
        let _ = run(Limits::kib(16, 64), (), |()| {
            Public(black_box(recurse(black_box(1000))))
        });
        return;
    }
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "overflow_ends_abruptly_in_a_child_process",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap()
        .status;
    assert!(
        !status.success(),
        "an overflow of the secret stack was not fatal"
    );
    assert!(
        status.signal().is_some(),
        "expected termination by a signal, got {status:?}"
    );
}

/// Code without stack probes (C, assembly) can skip a single guard page with one large frame.
#[test]
fn one_mebibyte_below_the_stack_is_inaccessible() {
    let Public(local) = run(Limits::kib(16, 64), (), |()| {
        let mut local = 0u8;
        Public(std::ptr::from_mut(black_box(&mut local)).addr())
    })
    .unwrap();
    // The thread keeps its stack for the next call, so it is still mapped here.
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let mapping = |at: usize| {
        maps.lines().find_map(|line| {
            let (range, rest) = line.split_once(' ')?;
            let (start, end) = range.split_once('-')?;
            let start = usize::from_str_radix(start, 16).ok()?;
            let end = usize::from_str_radix(end, 16).ok()?;
            (start..end).contains(&at).then_some((start, rest))
        })
    };
    let (bottom, stack) = mapping(local).unwrap();
    assert!(stack.starts_with("rw"), "control: {stack}");
    let (start, below) = mapping(bottom - 1).unwrap();
    assert!(below.starts_with("---p"), "{below}");
    assert!(bottom - start >= 1 << 20, "{} bytes", bottom - start);
}

struct RunsOnDrop(mpsc::Sender<bool>);

impl Drop for RunsOnDrop {
    fn drop(&mut self) {
        let result = run(Limits::kib(16, 64), (), |()| black_box(true));
        let _ = self.0.send(result.is_ok_and(|value| value));
    }
}

/// A thread destroys its variables in reverse order: the stack it keeps is gone before `VALUE` calls `run`.
#[test]
fn run_works_in_a_destructor_while_the_thread_ends() {
    thread_local!(static VALUE: RefCell<Option<RunsOnDrop>> = const { RefCell::new(None) });
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        VALUE.set(Some(RunsOnDrop(sender)));
        run(Limits::kib(16, 64), (), |()| ()).unwrap();
    })
    .join()
    .unwrap();
    assert_eq!(receiver.recv(), Ok(true));
}
