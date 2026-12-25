//! Whole age calls as in PQKeep's `files/age_io.rs`: one hybrid recipient (mlkem768x25519).
//! External parts: 0 identity text (inverted), 1 recipient, 2 encrypted file, 3 file with an empty last chunk,
//! 4 file with a wrong header MAC.

use crate::io::{Damaged, PLAIN_LEN, Plain, PlainSink, Same, copy, part};
#[cfg(not(feature = "patched"))]
use std::hint::black_box;
use std::io::{ErrorKind, Read, Write};
use zeroize::Zeroize;

const TEXT: usize = 77;

/// Everything the original crate keeps in thread-local or static memory, created outside the locked memory.
#[cfg(not(feature = "patched"))]
pub fn prepare() {
    black_box(age_core::format::grease_the_joint());
    black_box(age::DecryptError::InvalidHeader.to_string());
}

/// The vendored crates have neither.
#[cfg(feature = "patched")]
pub fn prepare() {}

fn with_text<R>(external: &[u8], f: impl FnOnce(&str) -> R) -> R {
    let mut text = [0u8; TEXT];
    for (b, inverted) in text.iter_mut().zip(part(external, 0)) {
        unsafe { core::ptr::write_volatile(b, !*inverted) };
    }
    let result = f(std::str::from_utf8(&text).unwrap());
    text.zeroize();
    result
}

/// Harness only, no provider.
#[inline(never)]
pub fn null(external: &[u8]) -> bool {
    crate::random::null(&[16, 16, 64]);
    let ok = with_text(external, |text| text.starts_with("AGE-SECRET-KEY-PQ-1"));
    let mut sink = PlainSink { at: 0, same: true };
    let source = Plain {
        at: 0,
        len: PLAIN_LEN,
    };
    copy(source, &mut sink).is_ok() && sink.same && ok
}

pub fn encrypt_to(external: &[u8], len: usize, target: impl Write) -> bool {
    let recipient: age::pq::Recipient = std::str::from_utf8(part(external, 1))
        .unwrap()
        .parse()
        .unwrap();
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient));
    let written = encryptor.unwrap().wrap_output(target).and_then(|mut w| {
        copy(Plain { at: 0, len }, &mut w)?;
        w.finish()
    });
    written.is_ok()
}

fn decrypt_from(external: &[u8], file: impl Read, sink: &mut PlainSink) -> std::io::Result<()> {
    let decryptor = age::Decryptor::new(file).unwrap();
    let identity: age::pq::Identity = with_text(external, |text| text.parse().unwrap());
    let reader = decryptor.decrypt(std::iter::once(&identity as &dyn age::Identity));
    copy(reader.unwrap(), sink)
}

/// The output must be the very file the search patterns were computed from.
#[inline(never)]
pub fn encrypt(external: &[u8]) -> bool {
    let mut target = Same {
        expected: part(external, 2),
        same: true,
    };
    encrypt_to(external, PLAIN_LEN, &mut target) && target.complete()
}

pub fn decrypt_file(external: &[u8], file: &[u8], len: usize) -> bool {
    let mut sink = PlainSink { at: 0, same: true };
    decrypt_from(external, file, &mut sink).is_ok() && sink.same && sink.at == len
}

#[inline(never)]
pub fn decrypt(external: &[u8]) -> bool {
    decrypt_file(external, part(external, 2), PLAIN_LEN)
}

/// Refused at the last chunk, after two chunks of plaintext.
#[inline(never)]
pub fn damaged(external: &[u8]) -> bool {
    refused(external, Damaged(part(external, 2)))
}

/// A sender can produce this; age then builds a localised message.
#[inline(never)]
pub fn empty_chunk(external: &[u8]) -> bool {
    refused(external, part(external, 3))
}

/// Refused after the file key was recovered, before any plaintext.
#[inline(never)]
pub fn bad_mac(external: &[u8]) -> bool {
    let decryptor = age::Decryptor::new(part(external, 4)).unwrap();
    let identity: age::pq::Identity = with_text(external, |text| text.parse().unwrap());
    let result = decryptor.decrypt(std::iter::once(&identity as &dyn age::Identity));
    matches!(result.err(), Some(age::DecryptError::InvalidMac))
}

fn refused(external: &[u8], file: impl Read) -> bool {
    let mut sink = PlainSink { at: 0, same: true };
    let result = decrypt_from(external, file, &mut sink);
    result.is_err_and(|e| e.kind() == ErrorKind::InvalidData) && sink.same && sink.at == 131_072
}
