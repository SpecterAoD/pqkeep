//! Padding, marker and unknown non-critical packets around a message are skipped (RFC 9580, 4.3, 5.8, 5.14), in every position and
//! with every kind of length; anything else is refused (#648).
#![allow(clippy::unwrap_used, missing_docs)]

mod pgp_message;

use std::sync::LazyLock;

use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp_message::{LARGE, Own, literal};
use pqkeep_container::Error;

#[global_allocator]
static ALLOCATOR: secretrun::SecretAlloc = secretrun::SecretAlloc::system();

const MARKER: &[u8] = b"\xCA\x03PGP";
const PLAIN: usize = 5000;
const DAMAGED: Error = Error::InvalidInput { field: "openpgp" };

/// Recipient packet and SEIPD body.
struct Parts {
    own: Own,
    head: Vec<u8>,
    body: Vec<u8>,
}

static PARTS: LazyLock<std::sync::Mutex<Parts>> = LazyLock::new(|| {
    let own = Own::new();
    let (head, body) = own.encrypt(&literal(PLAIN), (AeadAlgorithm::Ocb, ChunkSize::C4KiB));
    std::sync::Mutex::new(Parts { own, head, body })
});

fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xC0 | tag, 0xFF];
    out.extend(u32::try_from(body.len()).unwrap().to_be_bytes());
    out.extend(body);
    out
}

/// SEIPD with a partial first part of 512 bytes, parts of 1 and 256 bytes and a fixed last part.
fn partial(body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xD2];
    let mut at = 0;
    for power in [9u8, 0, 8, 0] {
        let length = 1usize << power;
        out.push(0xE0 | power);
        out.extend(&body[at..at + length]);
        at += length;
    }
    out.push(0xFF);
    out.extend(u32::try_from(body.len() - at).unwrap().to_be_bytes());
    out.extend(&body[at..]);
    out
}

/// Decrypts `before`, recipient, `between`, SEIPD, `after`; with a fixed and with partial lengths.
fn decrypt(before: &[u8], between: &[u8], after: &[u8]) -> [Result<(), Error>; 2] {
    let parts = PARTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    [packet(18, &parts.body), partial(&parts.body)].map(|sealed| {
        let message = [before, &parts.head, between, &sealed, after].concat();
        let (plain, _) = parts
            .own
            .decrypt_message(&message, pqkeep_openpgp::pgp_decrypt_file)?;
        assert_eq!(plain, vec![b'a'; PLAIN]);
        Ok(())
    })
}

const FINE: [Result<(), Error>; 2] = [Ok(()), Ok(())];
const REFUSED: [Result<(), Error>; 2] = [Err(DAMAGED), Err(DAMAGED)];

#[test]
fn padding_and_marker_are_skipped_in_every_position_of_a_message() {
    let padding = packet(21, &[7; 300]);
    let both = [&padding[..], MARKER, &padding].concat();
    assert_eq!(decrypt(&[], &[], &[]), FINE, "control");
    let unknown = [packet(40, &[7; 300]), packet(63, &[])].concat();
    for skipped in [&padding[..], MARKER, &both, &packet(21, &[]), &unknown] {
        assert_eq!(decrypt(skipped, &[], &[]), FINE);
        assert_eq!(decrypt(&[], skipped, &[]), FINE);
        assert_eq!(decrypt(&[], &[], skipped), FINE);
        assert_eq!(decrypt(skipped, skipped, skipped), FINE);
    }
}

#[test]
fn anything_else_after_the_message_is_refused() {
    let second = PARTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .body
        .clone();
    for after in [
        // Another message, a signature, a marker that is none, wrong lengths, no packet.
        packet(18, &second),
        packet(2, &[6; 40]),
        // Unknown and critical.
        packet(39, &[0; 4]),
        packet(10, b"PGPX"),
        packet(10, b"pgp"),
        packet(21, &[0; 9])[..14].to_vec(),
        vec![0xD5],
        vec![0],
    ] {
        assert_eq!(decrypt(&[], &[], &after), REFUSED, "{:?}", after.get(..8));
    }
    // Padding in parts and the legacy packet format are not supported.
    for after in [&[0xD5, 0xE9][..], b"\xA8\x03PGP"] {
        let refused = [Err(Error::Unsupported), Err(Error::Unsupported)];
        assert_eq!(decrypt(&[], &[], after), refused, "{after:?}");
    }
}

/// The limits are 1 MiB up to the encrypted data, 1 MiB behind it and 4096 packets altogether.
#[test]
fn skipped_packets_are_limited_in_size_and_number() {
    const MIB: usize = 1024 * 1024;
    let head = PARTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .head
        .len();
    // The filter reads at least 36 bytes of the encrypted data as well.
    let most = MIB - head - 6 - 6 - 36;
    assert_eq!(decrypt(&packet(21, &vec![0; most]), &[], &[]), FINE);
    assert_eq!(decrypt(&packet(21, &vec![0; MIB]), &[], &[]), REFUSED);
    assert_eq!(decrypt(&[], &packet(21, &vec![0; MIB]), &[]), REFUSED);
    assert_eq!(decrypt(&[], &[], &packet(21, &vec![0; MIB - 6])), FINE);
    assert_eq!(decrypt(&[], &[], &packet(21, &vec![0; MIB - 5])), REFUSED);
    // Recipient and encrypted data are two of them.
    assert_eq!(decrypt(&MARKER.repeat(4000), &[], &MARKER.repeat(94)), FINE);
    assert_eq!(
        decrypt(&MARKER.repeat(4000), &[], &MARKER.repeat(95)),
        REFUSED
    );
}

/// Behind the encrypted data nothing of any size is read into the locked region.
#[test]
fn a_large_packet_after_the_message_is_refused() {
    let large = packet(21, &vec![0; LARGE]);
    assert_eq!(decrypt(&[], &[], &large), REFUSED);
}
