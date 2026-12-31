//! AES-256-GCM calculates round keys and GHASH values from the key. None of them is found after [`run`], in none of the
//! representations that the crates use on this CPU (#636). Controls: a cipher kept on purpose, a call without `run`.

// Tests may use unwrap/expect.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation
)]

mod common;

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use common::child;
use common::derived::{aes256_gcm, hardware};
use common::key_search::deep;
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use secretrun::{Limits, Public, run};
use std::hint::black_box;

const TEST: &str = "derived_aes_keys_are_not_found_after_run";
const LIMITS: Limits = Limits::kib(64, 64);

/// Without a simple order in the bits: bitsliced, a plain sequence would look like the masks of the implementation.
fn key_byte(i: usize) -> u8 {
    ((i as u32 + 1).wrapping_mul(0x9E37_79B9).rotate_left(11) >> 13) as u8 ^ (i * i) as u8
}

fn cipher() -> Aes256Gcm {
    Aes256Gcm::new(&std::array::from_fn::<u8, 32, _>(key_byte).into())
}

/// Both directions, with enough blocks for the ways that handle several at once.
#[inline(never)]
fn encrypt_and_decrypt() {
    let cipher = cipher();
    let (nonce, mut data) = (Nonce::default(), [0x11u8; 1024]);
    let tag = cipher
        .encrypt_inout_detached(&nonce, b"aad", data.as_mut_slice().into())
        .unwrap();
    cipher
        .decrypt_inout_detached(&nonce, b"aad", data.as_mut_slice().into(), &tag)
        .unwrap();
    assert_eq!(data, [0x11; 1024]);
    black_box((&mut data, &cipher));
}

/// `run` with permitted `mlock` memory. The thread keeps that stack, and unlike `memfd_secret` the search can read it.
fn run_in_mlock_memory() {
    let files = getrlimit(Resource::Nofile);
    // Without a free descriptor there is no `memfd_secret`.
    let none = Rlimit {
        current: Some(0),
        maximum: files.maximum,
    };
    setrlimit(Resource::Nofile, none).unwrap();
    let outcome = run(LIMITS.allow_mlock(true), Public(()), |Public(())| {
        encrypt_and_decrypt();
    });
    setrlimit(Resource::Nofile, files).unwrap();
    outcome.unwrap();
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    assert!(!maps.contains("secretmem"), "control: readable memory");
}

fn child(case: &str) {
    deep(16, || match case {
        "kept" => std::mem::forget(black_box(Box::new(cipher()))),
        "direct" => encrypt_and_decrypt(),
        "secretmem" => run(LIMITS, Public(()), |Public(())| encrypt_and_decrypt()).unwrap(),
        _ => run_in_mlock_memory(),
    });
    child::report();
}

#[test]
fn derived_aes_keys_are_not_found_after_run() {
    if let Some(case) = child::case() {
        return child(&case);
    }
    let forms = aes256_gcm(&std::array::from_fn(key_byte));
    let (kept, direct) = (
        child::hits(TEST, "kept", &forms),
        child::hits(TEST, "direct", &forms),
    );
    println!("CPU instructions for AES and GHASH: {:?}", hardware());
    for ((form, kept), direct) in forms.iter().zip(&kept).zip(&direct) {
        let all = kept.iter().all(|n| *n > 0);
        assert!(
            all || !form.kept,
            "control does not find {}: {kept:?}",
            form.name
        );
        let seen = direct.iter().filter(|n| **n > 0).count();
        let of = direct.len();
        println!("{}: kept={all}, without run {seen} of {of}", form.name);
        if !all && seen == 0 {
            println!("NOT TESTED on this CPU: {}", form.name);
        }
    }
    for case in ["secretmem", "mlock"] {
        child::assert_nothing_left(TEST, case, &forms);
    }
}
