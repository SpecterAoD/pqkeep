//! Framing of an encrypted message: recipients, encrypted data, and only skipped packets around.

use std::io::{BufReader, Read, Result as IoResult, Seek, SeekFrom};

use super::{MAX_PACKETS, MAX_RECIPIENTS, Packets, Refusal, header, pkesk, seipd};

/// Largest part before the encrypted data and behind it.
const MAX_AROUND: usize = 1024 * 1024;
/// Encrypted data (SEIPD).
const SEALED: u8 = 18;

/// The parts of an encrypted message that rPGP may read.
#[derive(Debug, PartialEq, Eq)]
pub struct Sealed {
    /// The recipient packets.
    pub recipients: Vec<u8>,
    /// Where the packet with the encrypted data starts in the file.
    pub start: u64,
    /// The end of that packet.
    pub end: u64,
}

/// The start of a message up to the header of the encrypted data.
struct Head {
    recipients: Vec<u8>,
    start: usize,
    /// End of the encrypted data; `None`: its parts have to be followed.
    end: Option<u64>,
    /// Number of packets so far.
    count: usize,
}

fn head(prefix: &[u8]) -> Result<Head, Refusal> {
    let mut packets = Packets::new(prefix);
    let (mut recipients, mut number) = (Vec::new(), 0);
    loop {
        if packets.data.is_empty() {
            return Err(Refusal::Malformed("no encrypted data"));
        }
        let (tag, length, head) = header(packets.data)?;
        if tag == SEALED {
            if number == 0 {
                return Err(Refusal::Malformed("no recipients"));
            }
            if packets.count == MAX_PACKETS {
                return Err(Refusal::Malformed("too many packets"));
            }
            let body = packets.data.get(head..).unwrap_or_default();
            seipd(&body[..length.map_or(body.len(), |length| length.min(body.len()))])?;
            let start = prefix.len() - packets.data.len();
            return Ok(Head {
                recipients,
                start,
                end: length.map(|length| start as u64 + head as u64 + length as u64),
                count: packets.count + 1,
            });
        }
        let Some((tag, body, packet)) = packets.one()? else {
            continue;
        };
        match tag {
            1 if number < MAX_RECIPIENTS => pkesk(body)?,
            _ => return Err(Refusal::Unsupported("message packet")),
        }
        number += 1;
        recipients.extend_from_slice(packet);
    }
}

/// End of a packet in parts (RFC 9580, 4.2.1.4) whose first length is at `at`. If the file of size `total` ends before,
/// the packet does as well; decryption then finds it truncated.
fn end_of_parts(source: impl Read + Seek, mut at: u64, total: u64) -> IoResult<u64> {
    let mut source = BufReader::new(source);
    source.seek(SeekFrom::Start(at))?;
    while at < total {
        let mut length = [0xc0 | SEALED, 0, 0, 0, 0, 0];
        source.read_exact(&mut length[1..2])?;
        if let first @ 224..=254 = length[1] {
            let part = 1u32 << (first & 0x1f);
            source.seek_relative(part.into())?;
            at += 1 + u64::from(part);
            continue;
        }
        let size = match length[1] {
            0..=191 => 2,
            255 => 6,
            _ => 3,
        };
        if at + size as u64 - 1 > total {
            break;
        }
        source.read_exact(&mut length[2..size])?;
        let last = header(&length).ok().and_then(|(_, length, _)| length);
        at += size as u64 - 1 + last.unwrap_or_default() as u64;
        return Ok(at.min(total));
    }
    Ok(total)
}

fn read(source: &mut (impl Read + Seek), from: u64, limit: usize) -> IoResult<Vec<u8>> {
    source.seek(SeekFrom::Start(from))?;
    let mut data = Vec::new();
    source.take(limit as u64).read_to_end(&mut data)?;
    Ok(data)
}

/// Checks an encrypted file of size `total`: recipient packets and header of the encrypted data against the allow-list,
/// around them only marker, padding and unknown non-critical packets. The encrypted data itself is not checked.
///
/// # Errors
/// Reading; inside [`Refusal`] as [`check`](super::check).
pub fn message(mut source: impl Read + Seek, total: u64) -> IoResult<Result<Sealed, Refusal>> {
    let head = match head(&read(&mut source, 0, MAX_AROUND)?) {
        Ok(head) => head,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let start = head.start as u64;
    let end = match head.end {
        Some(end) if end > total => return Ok(Err(Refusal::Malformed("truncated"))),
        Some(end) => end,
        None => end_of_parts(&mut source, start + 1, total)?,
    };
    let rest = read(&mut source, end, MAX_AROUND + 1)?;
    let mut packets = Packets {
        count: head.count,
        ..Packets::new(&rest)
    };
    Ok(match packets.following() {
        Ok(None) if rest.len() <= MAX_AROUND => Ok(Sealed {
            recipients: head.recipients,
            start,
            end,
        }),
        Ok(_) => Err(Refusal::Malformed("trailing data")),
        Err(refusal) => Err(refusal),
    })
}
