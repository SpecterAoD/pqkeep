//! Decrypted messages are read in constant memory, whatever packets the sender put inside; what is not one
//! literal packet with optional signatures and padding gives no output.
#![allow(clippy::unwrap_used)]

#[path = "../../secretrun/tests/common/allocator.rs"]
mod allocator;
mod pgp_message;

use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp_message::{LARGE, Own, literal};
use pqkeep_container::Error;

const MIB: usize = 1024 * 1024;

fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xC0 | tag, 0xFF];
    out.extend(u32::try_from(body.len()).unwrap().to_be_bytes());
    out.extend(body);
    out
}

/// PQKeep skips signatures inside messages, so the contents do not matter.
fn signature(size: usize) -> Vec<u8> {
    packet(2, &vec![0; size])
}

fn one_pass() -> Vec<u8> {
    packet(4, &[3, 0, 10, 27, 1, 2, 3, 4, 5, 6, 7, 8, 1])
}

/// With the largest chunk the least memory is left.
fn decrypt(own: &Own, packets: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
    let mode = (AeadAlgorithm::Ocb, ChunkSize::C4MiB);
    own.decrypt(&packets.concat(), mode, |_| ())
}

/// Before, rPGP kept every signature packet in memory: the process ended instead of reporting an error.
#[test]
fn many_or_large_ignored_packets_decrypt() {
    let own = Own::new();
    let data = literal(33);
    let messages = [
        vec![signature(1000).repeat(10_000), data.clone()],
        vec![signature(LARGE), data.clone()],
        vec![
            one_pass().repeat(50_000),
            data.clone(),
            signature(100).repeat(50_000),
        ],
        vec![one_pass(), data.clone(), signature(LARGE)],
        // Padding, private use, unassigned but not critical, marker.
        vec![packet(21, &vec![0; LARGE]), data.clone()],
        vec![data.clone(), packet(21, &vec![0; LARGE])],
        vec![packet(60, &vec![0; LARGE]), data.clone()],
        vec![packet(40, &[0; 10]), packet(10, b"PGP"), data],
    ];
    for (index, message) in messages.iter().enumerate() {
        assert_eq!(decrypt(&own, message).unwrap(), [b'a'; 33], "{index}");
    }
}

#[test]
fn a_file_name_and_partial_lengths_are_read() {
    let own = Own::new();
    let named = [&[b'b', 255][..], &[b'x'; 255], &[0; 4], b"text"].concat();
    assert_eq!(decrypt(&own, &[packet(11, &named)]).unwrap(), b"text");
    // First part 512 bytes (0xE9), rest 10 bytes.
    let body = [&[b'b', 0, 0, 0, 0, 0][..], &[b'a'; 516]].concat();
    let parts = [&[0xCB, 0xE9][..], &body[..512], &[10], &body[512..]].concat();
    assert_eq!(decrypt(&own, &[parts]).unwrap(), [b'a'; 516]);
}

#[test]
fn other_structures_are_refused() {
    let own = Own::new();
    let data = literal(33);
    let short = data[..data.len() - 1].to_vec();
    let messages = [
        ("empty", vec![]),
        ("no literal", vec![signature(10)]),
        ("two literals", vec![data.clone(), data.clone()]),
        ("truncated literal", vec![short]),
        ("literal header only", vec![packet(11, b"b")]),
        ("compressed", vec![packet(8, &[&[0], &data[..]].concat())]),
        ("nested encryption", vec![packet(18, &[2; MIB])]),
        ("missing signature", vec![one_pass(), data.clone()]),
        (
            "signature without one-pass",
            vec![data.clone(), signature(10)],
        ),
        (
            "one-pass after the literal",
            vec![data.clone(), one_pass(), signature(10)],
        ),
        ("critical unknown", vec![packet(25, &[0]), data.clone()]),
        ("not a packet", vec![data, vec![0; 5]]),
    ];
    for (name, message) in messages {
        let result = decrypt(&own, &message);
        assert!(matches!(result, Err(Error::Decrypt)), "{name}: {result:?}");
    }
}

#[test]
fn a_signature_inside_is_reported_as_unverified() {
    let own = Own::new();
    let data = literal(33);
    let padding = packet(21, &[0; 10]);
    let messages = [
        ("none", vec![data.clone()], false),
        ("padding", vec![data.clone(), padding.clone()], false),
        (
            "one-pass",
            vec![one_pass(), data.clone(), signature(10), padding],
            true,
        ),
        ("prefixed", vec![signature(10), data], true),
    ];
    for (name, message, expected) in messages {
        let mode = (AeadAlgorithm::Ocb, ChunkSize::C4MiB);
        let (_, report) = own
            .decrypt_reporting(&message.concat(), mode, |_| ())
            .unwrap();
        assert_eq!(report.unverified_signature, expected, "{name}");
    }
}
