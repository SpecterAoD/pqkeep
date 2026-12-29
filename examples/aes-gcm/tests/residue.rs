//! Searches the process memory for key and plaintext after a call, with and without `run`. The scanner is the one of
//! `secretrun`. Each case runs in its own process, because the control leaves its copies behind.

#[path = "../../../crates/secretrun/tests/common/residue.rs"]
mod residue;

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{AeadInOut, Generate, KeyInit};
use secretrun::SecretBytes;
use secretrun_example_aes_gcm::{open, seal};
use std::hint::black_box;

const CHILD: &str = "SECRETRUN_EXAMPLE_CHILD";

fn key_byte(i: usize) -> u8 {
    0xC3 ^ (i as u8).wrapping_mul(13)
}

fn text_byte(i: usize) -> u8 {
    0x3A ^ (i as u8).wrapping_mul(29)
}

fn nonce() -> [u8; 12] {
    Generate::generate()
}

/// Locked buffer that never had a copy elsewhere.
fn filled(len: usize, byte: fn(usize) -> u8) -> SecretBytes {
    let mut buffer = SecretBytes::zeroed(len).unwrap();
    for (i, target) in buffer.expose_mut().iter_mut().enumerate() {
        *target = byte(i);
    }
    buffer
}

fn protected() {
    let (key, mut message) = (filled(32, key_byte), filled(128, text_byte));
    let nonce = nonce();
    let tag = seal(&key, nonce, &mut message).unwrap().unwrap();
    assert!(open(&key, nonce, &mut message, tag).unwrap());
}

/// The same work without `run`, some frames deeper than the search, which would overwrite it otherwise.
#[inline(never)]
fn direct(levels: usize) {
    let pad = black_box([0u8; 2048]);
    if levels > 0 {
        direct(levels - 1);
    } else {
        let (key, mut message) = (filled(32, key_byte), filled(128, text_byte));
        let cipher = Aes256Gcm::new_from_slice(key.expose()).unwrap();
        // Never freed: a freed copy may be overwritten by the search itself, and the control must not depend on that.
        let text = message.expose().to_vec().leak();
        let nonce = nonce().into();
        let sealed = cipher.encrypt_inout_detached(&nonce, b"", message.expose_mut().into());
        black_box((&cipher, text, sealed.is_ok()));
    }
    black_box(&pad);
}

/// Does the search find the first two round keys (the halves of the key) and the plaintext?
fn found() -> [bool; 3] {
    let first: Vec<u8> = (0..16).map(|i| !key_byte(i)).collect();
    let second: Vec<u8> = (16..32).map(|i| !key_byte(i)).collect();
    let text: Vec<u8> = (64..80).map(|i| !text_byte(i)).collect();
    let hits = residue::scan(&[&first, &second, &text]);
    [0, 1, 2].map(|i| hits[i].open + hits[i].locked + hits[i].stack > 0)
}

#[test]
fn the_search_finds_key_and_plaintext_only_without_run() {
    match std::env::var(CHILD).as_deref() {
        Ok("protected") => protected(),
        Ok(_) => direct(16),
        Err(_) => {
            for (mode, expected) in [
                ("direct", "[true, true, true]"),
                ("protected", "[false, false, false]"),
            ] {
                let out = std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "the_search_finds_key_and_plaintext_only_without_run",
                    ])
                    .args(["--nocapture", "--test-threads=1"])
                    .env(CHILD, mode)
                    .output()
                    .unwrap();
                let printed = String::from_utf8_lossy(&out.stdout);
                assert!(
                    printed.contains(&format!("found {expected}")),
                    "{mode}: {out:?}"
                );
            }
            return;
        }
    }
    println!("found {:?}", found());
}

#[test]
fn a_wrong_tag_is_refused() {
    let (key, mut message) = (filled(32, key_byte), filled(128, text_byte));
    let nonce = nonce();
    let mut tag = seal(&key, nonce, &mut message).unwrap().unwrap();
    tag[0] ^= 1;
    assert!(!open(&key, nonce, &mut message, tag).unwrap());
}
