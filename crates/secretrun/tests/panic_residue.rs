//! A panic in the middle of crypto code inside [`run`]: afterwards the process memory is searched for key and plaintext.
//! Every case runs in its own process, because memory is process-wide and the control leaves its copies behind.

// Tests may use unwrap/expect.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation,
    clippy::panic
)]

mod common;
#[path = "common/ends.rs"]
mod ends;

use aes_gcm::aead::{self, AeadInOut, Buffer, KeyInit};
use common::key_search::{KeyHits, deep, key_hits, key_needles};
use common::residue::scan;
use ends::{Crash, crash, finish};
use secretrun::{Limits, run};
use std::hint::black_box;
use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::{Output, Stdio};

const CHILD: &str = "SECRETRUN_PANIC_CHILD";
const LIMITS: Limits = Limits::kib(512, 4096).allow_mlock(cfg!(windows));

fn key_byte(i: usize) -> u8 {
    0xC3 ^ (i as u8).wrapping_mul(13)
}

fn text_byte(i: usize) -> u8 {
    0x3A ^ (i as u8).wrapping_mul(29)
}

/// Message buffer that panics when the cipher appends the tag: key schedule, hash state and message are in use.
struct Failing(Vec<u8>);

impl AsRef<[u8]> for Failing {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsMut<[u8]> for Failing {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Buffer for Failing {
    fn extend_from_slice(&mut self, _: &[u8]) -> aead::Result<()> {
        panic!("injected failure");
    }

    fn truncate(&mut self, len: usize) {
        self.0.truncate(len);
    }
}

/// Encrypts with a key that exists only in here, and panics before the cipher returns.
#[inline(never)]
fn seal_and_panic() {
    let key: [u8; 32] = std::array::from_fn(key_byte);
    let text: Vec<u8> = (0..128).map(text_byte).collect();
    let mut message = Failing(text.clone());
    let cipher = aes_gcm::Aes256Gcm::new(black_box(&key).into());
    let sealed = cipher.encrypt_in_place(&[0u8; 12].into(), b"aad", &mut message);
    black_box((&key, &text, &message.0, sealed.is_ok()));
}

/// Hits of the key and of the plaintext anywhere in readable memory, the own stack included.
fn hits() -> (KeyHits, usize) {
    let mut needles = key_needles(key_byte);
    needles.push((64..80).map(|i| !text_byte(i)).collect());
    let needles: Vec<&[u8]> = needles.iter().map(Vec::as_slice).collect();
    let mut counts: Vec<usize> = scan(&needles)
        .iter()
        .map(|found| found.open + found.locked + found.stack)
        .collect();
    let text = counts.pop().unwrap();
    (key_hits(&counts), text)
}

fn child(test: &str, mode: &str, backtrace: &str) -> Output {
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD, mode)
        .env("RUST_BACKTRACE", backtrace)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    finish(child)
}

fn mode() -> Option<String> {
    std::env::var(CHILD).ok()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn a_panic_inside_the_cipher_leaves_no_copy_that_the_search_finds() {
    if let Some(mode) = mode() {
        let caught = if mode == "direct" {
            // A silent hook: the default one would overwrite much of what is left on the stack.
            std::panic::set_hook(Box::new(|_| ()));
            catch_unwind(|| deep(16, seal_and_panic)).is_err()
        } else {
            catch_unwind(|| run(LIMITS, (), |()| seal_and_panic())).is_err()
        };
        assert!(caught);
        let (key, text) = hits();
        println!("{key:?}");
        println!("key={:?} text={}", key.seen(), text > 0);
        // The thread stays usable.
        assert!(run(LIMITS, (), |()| true).unwrap());
        println!("usable");
        return;
    }
    let test = "a_panic_inside_the_cipher_leaves_no_copy_that_the_search_finds";
    let control = stdout(&child(test, "direct", "0"));
    assert!(
        control.contains("key=[true, true, true] text=true"),
        "control: {control}"
    );
    let out = child(test, "protected", "0");
    let (printed, errors) = (stdout(&out), String::from_utf8_lossy(&out.stderr));
    assert!(
        out.status.success()
            && printed.contains("key=[false, false, false] text=false")
            && printed.contains("usable"),
        "{:?} {printed} {errors}",
        out.status
    );
}

/// A long backtrace exceeds what a pipe holds. Waiting for the end must read it, or the child counts as hanging.
#[test]
fn long_output_does_not_keep_a_child_from_ending() {
    const LEN: usize = 1 << 20;
    if mode().is_some() {
        std::io::stderr().write_all(&vec![b'e'; LEN]).unwrap();
        std::io::stdout().write_all(&vec![b'o'; LEN]).unwrap();
        return;
    }
    let out = child("long_output_does_not_keep_a_child_from_ending", "long", "0");
    assert!(out.status.success(), "{:?}", out.status);
    assert!(out.stderr.len() >= LEN && out.stdout.len() >= LEN);
}

/// On Windows a library of the system builds the backtrace with memory of its own, so the region does not fill up. The
/// backtrace has to end and must not take a copy along.
#[cfg(windows)]
#[test]
fn a_backtrace_ends_and_takes_no_copy_along() {
    if mode().is_some() {
        let caught = catch_unwind(|| run(LIMITS, (), |()| seal_and_panic())).is_err();
        let left = hits();
        let clean = left == (KeyHits::default(), 0);
        println!("caught={caught} clean={clean} {left:?}");
        return;
    }
    let test = "a_backtrace_ends_and_takes_no_copy_along";
    for backtrace in ["1", "full"] {
        let out = child(test, "backtrace", backtrace);
        let (printed, errors) = (stdout(&out), String::from_utf8_lossy(&out.stderr));
        assert!(errors.contains("stack backtrace:"), "control: {errors}");
        assert!(errors.contains("seal_and_panic"), "control: {errors}");
        assert!(printed.contains("caught=true clean=true"), "{printed}");
    }
}

/// The default hook builds the backtrace on the panicking thread, so it allocates in the region. It must not hang on the
/// lock the hook holds when the region is full, nor leave its cache behind in the region.
#[cfg(unix)]
#[test]
fn a_backtrace_ends_the_process_instead_of_hanging() {
    if let Some(mode) = mode() {
        let limits = Limits::kib(512, mode.parse().unwrap()).allow_mlock(cfg!(windows));
        let _ = catch_unwind(|| run(limits, (), |()| seal_and_panic()));
        println!("still alive");
        return;
    }
    let test = "a_backtrace_ends_the_process_instead_of_hanging";
    // Enough for the key, too little for a backtrace even of a stripped program without debug files of libc.
    for (heap_kib, message) in [("128", "region full"), ("131072", "still alive after")] {
        for backtrace in ["1", "full"] {
            let out = child(test, heap_kib, backtrace);
            let errors = String::from_utf8_lossy(&out.stderr);
            assert_eq!(
                crash(out.status),
                Some(Crash::Abort),
                "{heap_kib}: {errors}"
            );
            assert!(errors.contains(message), "{heap_kib}: {errors}");
            assert!(!stdout(&out).contains("still alive"));
        }
    }
}

/// Panics when it is dropped.
struct Bomb;

impl Drop for Bomb {
    fn drop(&mut self) {
        panic!("destructor panic");
    }
}

#[test]
fn a_destructor_panic_on_normal_return_is_an_ordinary_panic() {
    if mode().is_some() {
        let caught = catch_unwind(AssertUnwindSafe(|| {
            run(LIMITS, (), |()| {
                let _bomb = Bomb;
                let key: Vec<u8> = (0..32).map(key_byte).collect();
                black_box(&key);
            })
        }));
        let left = hits();
        let clean = left == (KeyHits::default(), 0);
        println!("caught={} clean={clean} {left:?}", caught.is_err());
        return;
    }
    let test = "a_destructor_panic_on_normal_return_is_an_ordinary_panic";
    let printed = stdout(&child(test, "bomb", "0"));
    assert!(printed.contains("caught=true clean=true"), "{printed}");
}

#[test]
fn a_destructor_panic_while_unwinding_ends_the_process() {
    if mode().is_some() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            run(LIMITS, (), |()| {
                let _bomb = Bomb;
                seal_and_panic();
            })
        }));
        println!("still alive");
        return;
    }
    let test = "a_destructor_panic_while_unwinding_ends_the_process";
    let out = child(test, "bomb", "0");
    assert_eq!(crash(out.status), Some(Crash::Abort), "{:?}", out.status);
    assert!(!stdout(&out).contains("still alive"));
}
