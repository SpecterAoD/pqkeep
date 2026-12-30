//! Pre-filter for `OpenPGP` data before rPGP (#479, option B). Only packet headers and their
//! first fields are read; only RFC 9980 algorithms in v6 packets are allowed (allow-list).
//! Everything else – old packet format, v4, RSA/DSA/NIST curves, password packets,
//! compression – is refused before rPGP parses it. Marker, padding and unknown non-critical packets are skipped
//! (#648): rPGP never sees them outside the encrypted part.

use std::io::Cursor;
use std::ops::RangeInclusive;

#[path = "pgp_sealed.rs"]
mod sealed;

pub use sealed::{Sealed, message};

/// Kind of data being checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Public certificate (transferable public key).
    Certificate,
    /// Encrypted message.
    Message,
    /// Detached signature.
    Signature,
}

/// Refusal reason (no contents).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Algorithm or packet not allowed.
    Unsupported(&'static str),
    /// Malformed structure.
    Malformed(&'static str),
}

/// ML-DSA-65+Ed25519, ML-DSA-87+Ed448 (RFC 9980).
pub const SIGNING: [u8; 2] = [30, 31];
/// ML-KEM-768+X25519, ML-KEM-1024+X448 (RFC 9980).
pub const ENCRYPTION: [u8; 2] = [35, 36];
/// SHA2-256, SHA2-512, SHA3-256, SHA3-512.
pub(crate) const HASHES: [u8; 4] = [8, 10, 12, 14];
const AES_256: u8 = 9;
/// OCB, GCM.
const AEAD: [u8; 2] = [2, 3];
const MARKER: u8 = 10;
const PADDING: u8 = 21;
/// Types an implementation must ignore if it does not know them (RFC 9580, 4.3).
const NON_CRITICAL: RangeInclusive<u8> = 40..=63;
/// Skipped packets included.
const MAX_PACKETS: usize = 4096;
const MAX_RECIPIENTS: usize = 64;

/// Packet header: (tag, length – `None` = partial, SEIPD only –, header length).
fn header(data: &[u8]) -> Result<(u8, Option<usize>, usize), Refusal> {
    let first = *data.first().ok_or(Refusal::Malformed("empty"))?;
    if first & 0x80 == 0 {
        return Err(Refusal::Malformed("not a packet"));
    }
    if first & 0x40 == 0 {
        return Err(Refusal::Unsupported("legacy packet format"));
    }
    let tag = first & 0x3f;
    match *data.get(1).ok_or(Refusal::Malformed("length"))? {
        o @ 0..=191 => Ok((tag, Some(usize::from(o)), 2)),
        o @ 192..=223 => {
            let o2 = *data.get(2).ok_or(Refusal::Malformed("length"))?;
            Ok((
                tag,
                Some((usize::from(o - 192) << 8) + usize::from(o2) + 192),
                3,
            ))
        }
        255 => {
            let b = data.get(2..6).ok_or(Refusal::Malformed("length"))?;
            let len = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
            let len = usize::try_from(len).map_err(|_| Refusal::Malformed("length"))?;
            Ok((tag, Some(len), 6))
        }
        _ if tag == 18 => Ok((tag, None, 2)),
        _ => Err(Refusal::Unsupported("partial length")),
    }
}

/// Header of a legacy packet (RFC 9580, 4.2.2), as [`header`]. Only used to step over it in a signature file.
fn legacy_header(data: &[u8]) -> Result<(u8, usize, usize), Refusal> {
    const REFUSED: Refusal = Refusal::Unsupported("legacy packet format");
    let first = field(data, 0)?;
    let size = match first & 3 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => return Err(REFUSED),
    };
    let tag = (first >> 2) & 0xf;
    if ![2, MARKER].contains(&tag) {
        return Err(REFUSED);
    }
    let bytes = data.get(1..=size).ok_or(Refusal::Malformed("length"))?;
    let length = bytes
        .iter()
        .fold(0, |length, byte| length << 8 | usize::from(*byte));
    Ok((tag, length, 1 + size))
}

/// One packet: tag, body, and the packet with its header.
type Packet<'a> = (u8, &'a [u8], &'a [u8]);

/// Steps through complete packets, over marker, padding and unknown non-critical ones. All count towards the limit.
struct Packets<'a> {
    data: &'a [u8],
    count: usize,
    /// Legacy signatures and markers have a length, too.
    legacy: bool,
}

impl<'a> Packets<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            count: 0,
            legacy: false,
        }
    }

    /// The next packet; `None`: it was skipped.
    fn one(&mut self) -> Result<Option<Packet<'a>>, Refusal> {
        self.count += 1;
        if self.count > MAX_PACKETS {
            return Err(Refusal::Malformed("trailing data"));
        }
        let (tag, length, head) = if self.legacy && field(self.data, 0)? & 0xc0 == 0x80 {
            legacy_header(self.data)?
        } else {
            let (tag, length, head) = header(self.data)?;
            (
                tag,
                length.ok_or(Refusal::Unsupported("partial length"))?,
                head,
            )
        };
        let end = head
            .checked_add(length)
            .ok_or(Refusal::Malformed("length"))?;
        let (packet, rest) = self
            .data
            .split_at_checked(end)
            .ok_or(Refusal::Malformed("truncated"))?;
        self.data = rest;
        let body = &packet[head..];
        match tag {
            PADDING => Ok(None),
            tag if NON_CRITICAL.contains(&tag) => Ok(None),
            MARKER if body == b"PGP" => Ok(None),
            MARKER => Err(Refusal::Malformed("marker")),
            _ => Ok(Some((tag, body, packet))),
        }
    }

    /// The next packet that is not skipped; `None` at the end.
    fn following(&mut self) -> Result<Option<Packet<'a>>, Refusal> {
        while !self.data.is_empty() {
            if let Some(packet) = self.one()? {
                return Ok(Some(packet));
            }
        }
        Ok(None)
    }
}

fn field(body: &[u8], at: usize) -> Result<u8, Refusal> {
    body.get(at)
        .copied()
        .ok_or(Refusal::Malformed("short packet"))
}

fn key(body: &[u8], allowed: &[u8]) -> Result<(), Refusal> {
    if field(body, 0)? != 6 {
        return Err(Refusal::Unsupported("key version"));
    }
    allowed
        .contains(&field(body, 5)?)
        .then_some(())
        .ok_or(Refusal::Unsupported("key algorithm"))
}

fn signature(body: &[u8]) -> Result<(), Refusal> {
    if field(body, 0)? != 6 {
        return Err(Refusal::Unsupported("signature version"));
    }
    if !SIGNING.contains(&field(body, 2)?) {
        return Err(Refusal::Unsupported("signature algorithm"));
    }
    HASHES
        .contains(&field(body, 3)?)
        .then_some(())
        .ok_or(Refusal::Unsupported("hash algorithm"))
}

fn pkesk(body: &[u8]) -> Result<(), Refusal> {
    if field(body, 0)? != 6 {
        return Err(Refusal::Unsupported("PKESK version"));
    }
    let id = usize::from(field(body, 1)?);
    if id != 0 && id != 33 {
        return Err(Refusal::Unsupported("recipient key version"));
    }
    ENCRYPTION
        .contains(&field(body, 2 + id)?)
        .then_some(())
        .ok_or(Refusal::Unsupported("encryption algorithm"))
}

fn seipd(body: &[u8]) -> Result<(), Refusal> {
    if field(body, 0)? != 2 {
        return Err(Refusal::Unsupported("SEIPD version"));
    }
    if field(body, 1)? != AES_256 || !AEAD.contains(&field(body, 2)?) {
        return Err(Refusal::Unsupported("cipher or AEAD mode"));
    }
    if field(body, 3)? > 16 || body.len() < 4 + 32 {
        return Err(Refusal::Malformed("SEIPD parameters"));
    }
    Ok(())
}

fn certificate_packet(tag: u8, body: &[u8], first: bool) -> Result<(), Refusal> {
    match (tag, first) {
        (6, true) => key(body, &SIGNING),
        (14, false) => key(body, &[SIGNING, ENCRYPTION].concat()),
        (13, false) => Ok(()),
        (2, false) => signature(body),
        _ => Err(Refusal::Unsupported("certificate packet")),
    }
}

/// The packets of a binary certificate that rPGP may parse, all of them checked.
///
/// # Errors
/// [`Refusal`] at the first packet that is broken or not allowed.
pub(crate) fn certificate(data: &[u8]) -> Result<Vec<u8>, Refusal> {
    let mut packets = Packets::new(data);
    let mut allowed = Vec::new();
    while let Some((tag, body, packet)) = packets.following()? {
        certificate_packet(tag, body, allowed.is_empty())?;
        allowed.extend_from_slice(packet);
    }
    if allowed.is_empty() {
        return Err(Refusal::Malformed("empty"));
    }
    Ok(allowed)
}

/// The signatures of a binary signature file in their order: the body of each that rPGP may parse, for others the
/// reason. Those are ignored if another one is valid (RFC 9580, 5.2.5).
///
/// # Errors
/// [`Refusal`] if there is something else in the file.
pub(crate) fn signatures(data: &[u8]) -> Result<Vec<Result<&[u8], Refusal>>, Refusal> {
    let mut packets = Packets {
        legacy: true,
        ..Packets::new(data)
    };
    let mut found = Vec::new();
    while let Some((tag, body, packet)) = packets.following()? {
        if tag != 2 {
            return Err(Refusal::Unsupported("signature packet"));
        }
        found.push(if packet[0] & 0x40 == 0 {
            Err(Refusal::Unsupported("legacy packet format"))
        } else {
            signature(body).map(|()| body)
        });
    }
    if found.is_empty() {
        return Err(Refusal::Malformed("empty"));
    }
    Ok(found)
}

/// Checks binary `OpenPGP` data (no armor) against the allow-list. A signature file needs one allowed signature.
///
/// # Errors
/// [`Refusal`] at the first packet that is broken or not allowed.
pub fn check(data: &[u8], kind: Kind) -> Result<(), Refusal> {
    match kind {
        Kind::Certificate => certificate(data).map(|_| ()),
        Kind::Signature => {
            let found = signatures(data)?;
            let allowed = found.iter().any(Result::is_ok);
            found
                .into_iter()
                .find(|signature| signature.is_ok() == allowed)
                .map_or(Ok(()), |signature| signature.map(|_| ()))
        }
        Kind::Message => message(Cursor::new(data), data.len() as u64)
            .unwrap_or(Err(Refusal::Malformed("read")))
            .map(|_| ()),
    }
}
