//! DE: Vorprüfung von `OpenPGP`-Daten vor rPGP (#479, Weg B). Nur Paketköpfe und die ersten
//!     Felder werden gelesen; zugelassen sind ausschließlich RFC-9980-Verfahren in v6-Paketen
//!     (Zulassungsliste). Alles andere – altes Paketformat, v4, RSA/DSA/NIST-Kurven, Passwort-
//!     Pakete, Kompression – wird abgelehnt, bevor rPGP es parst.
//! EN: Pre-filter for `OpenPGP` data before rPGP (#479, option B). Only packet headers and their
//!     first fields are read; only RFC 9980 algorithms in v6 packets are allowed (allow-list).
//!     Everything else – old packet format, v4, RSA/DSA/NIST curves, password packets,
//!     compression – is refused before rPGP parses it.

/// DE: Art der geprüften Daten. EN: Kind of data being checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// DE/EN: Öffentliches Zertifikat (transferable public key).
    Certificate,
    /// DE/EN: Verschlüsselte Nachricht / encrypted message.
    Message,
    /// DE/EN: Abgetrennte Signatur / detached signature.
    Signature,
}

/// DE: Grund der Ablehnung (ohne Inhalte). EN: Refusal reason (no contents).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// DE/EN: Verfahren oder Paket nicht zugelassen / algorithm or packet not allowed.
    Unsupported(&'static str),
    /// DE/EN: Kaputte Struktur / malformed structure.
    Malformed(&'static str),
}

/// DE/EN: ML-DSA-65+Ed25519, ML-DSA-87+Ed448 (RFC 9980).
pub const SIGNING: [u8; 2] = [30, 31];
/// DE/EN: ML-KEM-768+X25519, ML-KEM-1024+X448 (RFC 9980).
pub const ENCRYPTION: [u8; 2] = [35, 36];
/// DE/EN: SHA2-256, SHA2-512, SHA3-256, SHA3-512.
const HASHES: [u8; 4] = [8, 10, 12, 14];
const AES_256: u8 = 9;
/// DE/EN: OCB, GCM.
const AEAD: [u8; 2] = [2, 3];
const MAX_PACKETS: usize = 4096;
const MAX_RECIPIENTS: usize = 64;

/// DE: Paketkopf: (Tag, Länge – `None` = Teil-Länge, nur für SEIPD –, Kopflänge).
/// EN: Packet header: (tag, length – `None` = partial, SEIPD only –, header length).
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

/// DE: Paket: (Tag, Körper, restliche Daten); Teil-Länge: Körper bis Ende.
/// EN: Packet: (tag, body, remaining data); partial length: body up to the end.
fn packet(data: &[u8]) -> Result<(u8, &[u8], &[u8]), Refusal> {
    let (tag, len, head) = header(data)?;
    let Some(len) = len else {
        return Ok((tag, &data[head..], &[]));
    };
    let end = head.checked_add(len).ok_or(Refusal::Malformed("length"))?;
    let body = data.get(head..end).ok_or(Refusal::Malformed("truncated"))?;
    Ok((tag, body, &data[end..]))
}

/// DE: Prüft den Anfang einer verschlüsselten Datei der Gesamtgröße `total`: Empfänger-Pakete
///     vollständig, vom SEIPD-Paket nur der Kopf; bei fester Länge muss die Datei genau dort enden.
/// EN: Checks the start of an encrypted file of size `total`: recipient packets completely, only
///     the SEIPD header; with a fixed length the file must end exactly there.
///
/// # Errors
/// DE/EN: [`Refusal`] wie [`check`] / like [`check`].
pub fn check_message_prefix(prefix: &[u8], total: u64) -> Result<(), Refusal> {
    let (mut offset, mut recipients) = (0usize, 0usize);
    loop {
        let data = prefix
            .get(offset..)
            .ok_or(Refusal::Malformed("truncated"))?;
        let (tag, len, head) = header(data)?;
        if tag == 18 {
            if recipients == 0 {
                return Err(Refusal::Malformed("no recipients"));
            }
            seipd(data.get(head..).ok_or(Refusal::Malformed("truncated"))?)?;
            let Some(len) = len else { return Ok(()) };
            let end = offset as u64 + head as u64 + len as u64;
            return if end == total {
                Ok(())
            } else {
                Err(Refusal::Malformed("trailing data"))
            };
        }
        let (_, body, _) = packet(data)?;
        match tag {
            1 if recipients < MAX_RECIPIENTS => {
                recipients += 1;
                pkesk(body)?;
            }
            // DE/EN: Padding nur im verschlüsselten Teil / padding only inside the encrypted part.
            _ => return Err(Refusal::Unsupported("message packet")),
        }
        offset += head + body.len();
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

fn certificate(tag: u8, body: &[u8], first: bool) -> Result<(), Refusal> {
    match (tag, first) {
        (6, true) => key(body, &SIGNING),
        (14, false) => key(body, &[SIGNING, ENCRYPTION].concat()),
        (13 | 21, false) => Ok(()),
        (2, false) => signature(body),
        _ => Err(Refusal::Unsupported("certificate packet")),
    }
}

/// DE: Prüft `OpenPGP`-Binärdaten (ohne Armor) gegen die Zulassungsliste.
/// EN: Checks binary `OpenPGP` data (no armor) against the allow-list.
///
/// # Errors
/// DE/EN: [`Refusal`] beim ersten nicht zugelassenen oder kaputten Paket / at the first refused packet.
pub fn check(mut data: &[u8], kind: Kind) -> Result<(), Refusal> {
    let (mut count, mut recipients, mut sealed) = (0usize, 0usize, false);
    while !data.is_empty() {
        count += 1;
        if count > MAX_PACKETS || sealed {
            return Err(Refusal::Malformed("trailing data"));
        }
        let (tag, body, rest) = packet(data)?;
        match kind {
            Kind::Certificate => certificate(tag, body, count == 1)?,
            Kind::Signature if tag == 2 => signature(body)?,
            Kind::Signature => return Err(Refusal::Unsupported("signature packet")),
            Kind::Message => match tag {
                1 if recipients < MAX_RECIPIENTS => {
                    recipients += 1;
                    pkesk(body)?;
                }
                18 if recipients > 0 => {
                    seipd(body)?;
                    sealed = rest.is_empty();
                    return if sealed {
                        Ok(())
                    } else {
                        Err(Refusal::Malformed("trailing data"))
                    };
                }
                _ => return Err(Refusal::Unsupported("message packet")),
            },
        }
        data = rest;
    }
    match kind {
        Kind::Message => Err(Refusal::Malformed("no encrypted data")),
        _ if count == 0 => Err(Refusal::Malformed("empty")),
        _ => Ok(()),
    }
}
