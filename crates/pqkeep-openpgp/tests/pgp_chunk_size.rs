//! AEAD chunks of every size RFC 9580 allows (64 bytes to 4 MiB) decrypt; damaged messages give no output.
#![allow(clippy::unwrap_used)]

#[path = "../../secretrun/tests/common/allocator.rs"]
mod allocator;
mod pgp_message;

use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp_message::{LARGE, Own, literal};
use pqkeep_container::Error;

/// Header of the SEIPD body: version, cipher, mode, chunk size, salt.
const HEADER: usize = 4 + 32;
const TAG: usize = 16;
const MODES: [AeadAlgorithm; 2] = [AeadAlgorithm::Ocb, AeadAlgorithm::Gcm];

#[test]
fn every_chunk_size_decrypts() {
    let own = Own::new();
    for value in 0..=16u8 {
        let chunk = ChunkSize::try_from(value).unwrap();
        for aead in MODES {
            let plain = own.decrypt(&literal(33), (aead, chunk), |_| ()).unwrap();
            assert_eq!(plain, [b'a'; 33], "{chunk:?} {aead:?}");
        }
    }
}

/// Several chunks, and packets that end one byte before, at and after the end of a chunk.
#[test]
fn large_messages_and_chunk_borders_decrypt() {
    let own = Own::new();
    let overhead = literal(LARGE).len() - LARGE;
    for chunk in [ChunkSize::C256KiB, ChunkSize::C4MiB] {
        let size = chunk.as_byte_size() as usize;
        for length in [size - 1, size, size + 1, 2 * size, LARGE] {
            let length = length - overhead;
            for aead in MODES {
                let plain = own
                    .decrypt(&literal(length), (aead, chunk), |_| ())
                    .unwrap();
                assert!(plain.len() == length && plain.iter().all(|byte| *byte == b'a'));
            }
        }
    }
}

type Change = fn(&mut Vec<u8>);

/// Three full chunks of 64 bytes: every change is refused, nothing is published.
#[test]
fn changed_reordered_and_truncated_chunks_are_refused() {
    const CHUNK: usize = 64 + TAG;
    let changes: [(&str, Change); 10] = [
        ("salt", |body| body[HEADER - 1] ^= 1),
        ("chunk size", |body| body[3] += 1),
        ("first chunk", |body| body[HEADER] ^= 1),
        ("last chunk", |body| body[HEADER + 2 * CHUNK] ^= 1),
        ("final tag", |body| *body.last_mut().unwrap() ^= 1),
        ("no final tag", |body| body.truncate(HEADER + 3 * CHUNK)),
        ("part of a tag", |body| body.truncate(HEADER + TAG - 1)),
        ("last chunk missing", |body| {
            body.drain(HEADER + 2 * CHUNK..HEADER + 3 * CHUNK);
        }),
        ("swapped", |body| {
            let (first, second) = body[HEADER..].split_at_mut(CHUNK);
            first.swap_with_slice(&mut second[..CHUNK]);
        }),
        ("extra byte", |body| body.push(0)),
    ];
    let own = Own::new();
    let overhead = literal(100).len() - 100;
    let packets = literal(3 * 64 - overhead);
    for aead in MODES {
        let mode = (aead, ChunkSize::C64B);
        assert!(own.decrypt(&packets, mode, |_| ()).is_ok());
        for (name, change) in changes {
            let result = own.decrypt(&packets, mode, change);
            assert!(matches!(result, Err(Error::Decrypt)), "{name}: {result:?}");
        }
    }
}

/// The largest chunk is authenticated completely before any of it is used.
#[test]
fn a_change_in_the_largest_chunk_is_refused() {
    let own = Own::new();
    for aead in MODES {
        for from_end in [1, TAG + 1, 5 * 1024 * 1024] {
            let result = own.decrypt(&literal(LARGE), (aead, ChunkSize::C4MiB), |body| {
                let position = body.len() - from_end;
                body[position] ^= 1;
            });
            assert!(matches!(result, Err(Error::Decrypt)), "{from_end}");
        }
    }
}

/// Recipient packets for the same key with different session keys: no choice between them.
#[test]
fn different_session_keys_are_refused() {
    let own = Own::new();
    let mode = (AeadAlgorithm::Ocb, ChunkSize::C64KiB);
    let ((other, _), (head, body)) = (
        own.encrypt(&literal(9), mode),
        own.encrypt(&literal(9), mode),
    );
    let decrypt = |heads: &[&[u8]]| {
        let length = u32::try_from(body.len()).unwrap().to_be_bytes();
        let message = [&heads.concat()[..], &[0xD2, 0xFF], &length, &body].concat();
        own.decrypt_message(&message, pqkeep_openpgp::pgp_decrypt_file)
    };
    assert_eq!(decrypt(&[&head, &head]).unwrap().0, [b'a'; 9]);
    for heads in [[&head[..], &other], [&other, &head]] {
        assert!(matches!(decrypt(&heads), Err(Error::Decrypt)));
    }
}

/// The largest header together with the largest chunk is the most memory a message can need.
#[test]
fn sixty_four_recipients_and_the_largest_chunk_fit() {
    let mut own = Own::new();
    own.recipients = 64;
    let mode = (AeadAlgorithm::Ocb, ChunkSize::C4MiB);
    let plain = own.decrypt(&literal(LARGE), mode, |_| ()).unwrap();
    assert_eq!(plain.len(), LARGE);
}
