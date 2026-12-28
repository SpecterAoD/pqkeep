//! Copies the literal data out of a decrypted message. rPGP collects all signature packets in memory, which a
//! sender can use to exhaust the locked region; here every packet is read through a fixed buffer.

use std::io::{BufRead, Write};

use pgp::packet::PacketParser;
use pgp::types::Tag;

use super::pgp_io::read_failure;
use pqkeep_container::crypto::guarded::{CRYPTO, OK, Outcome, io};

/// Exactly one literal packet; signatures around it are skipped, not verified, and set `signature`.
/// Padding and unknown non-critical packets are ignored (RFC 9580, 4.3). Compressed (decompression
/// bombs) and nested encrypted data are refused.
pub(super) fn copy_literal(
    source: impl BufRead,
    target: &mut impl Write,
    signature: &mut bool,
) -> Outcome {
    let mut packets = PacketParser::new(source);
    let mut found = false;
    // One-pass signatures whose signature packet has not followed yet.
    let mut open = 0u64;
    while let Some(packet) = packets.next_ref() {
        let mut body = match packet {
            Ok(body) => body,
            Err(pgp::errors::Error::IO { source, .. }) => return read_failure(&source),
            Err(_) => return CRYPTO,
        };
        let outcome = match body.packet_header().tag() {
            Tag::LiteralData if !found => {
                found = true;
                literal(&mut body, target)
            }
            Tag::OnePassSignature if !found => {
                open += 1;
                skip(&mut body)
            }
            Tag::Signature if !found => {
                *signature = true;
                skip(&mut body)
            }
            Tag::Signature if open > 0 => {
                open -= 1;
                *signature = true;
                skip(&mut body)
            }
            Tag::Padding | Tag::Marker | Tag::UnassignedNonCritical(_) | Tag::Experimental(_) => {
                skip(&mut body)
            }
            _ => CRYPTO,
        };
        if outcome != OK {
            return outcome;
        }
    }
    if found && open == 0 { OK } else { CRYPTO }
}

fn skip(body: &mut impl BufRead) -> Outcome {
    copy(body, &mut std::io::sink())
}

fn literal(body: &mut impl BufRead, target: &mut impl Write) -> Outcome {
    // Format, length of the file name; then the name and a date (four bytes). PQKeep uses none of them.
    let mut head = [0u8; 2];
    let mut unused = [0u8; 255 + 4];
    let read = body
        .read_exact(&mut head)
        .and_then(|()| body.read_exact(&mut unused[..usize::from(head[1]) + 4]));
    match read {
        Ok(()) => copy(body, target),
        Err(error) => read_failure(&error),
    }
}

fn copy(source: &mut impl BufRead, target: &mut impl Write) -> Outcome {
    let mut buffer = [0u8; 16384];
    loop {
        let count = match source.read(&mut buffer) {
            Ok(0) => return OK,
            Ok(count) => count,
            Err(error) => return read_failure(&error),
        };
        if let Err(error) = target.write_all(&buffer[..count]) {
            return io(&error);
        }
    }
}
