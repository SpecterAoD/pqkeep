//! Signatures inside a decrypted message (#619). The hashes run along with the stream; everything else waits
//! until the message is authenticated to its end and its chunk buffer is freed. A bounded number of candidates is
//! kept, whatever the sender put inside.

use std::io::{BufRead, Read};

use pgp::composed::SignedPublicKey;
use pgp::types::{Fingerprint, KeyDetails};

use super::pgp_candidate::{Candidate, MAX_CANDIDATES, one_valid, parse};
use super::pgp_io::read_failure;
use super::pgp_verify::intended_for;
use pqkeep_container::crypto::guarded::Outcome;
use pqkeep_container::{Error, Result};

#[cfg(test)]
#[path = "pgp_inner_tests.rs"]
mod tests;

/// Largest signature packet that is checked (ML-DSA-87+Ed448 needs 4.7 KiB plus subpackets); with the byte that
/// shows a longer one it fits a block of 8 KiB.
const MAX_SIGNATURE: usize = 8191;
/// Subpackets of a signature that is checked, enough to name 64 recipients. Parsed, each takes far more memory.
const MAX_SUBPACKETS: usize = 128;
/// One-pass signature v6: head (5 bytes), salt (32), fingerprint (32), last byte.
const MAX_ONE_PASS: usize = 70;

/// A signature of a message, once the data was read. `own`: see [`intended_for`].
fn verify(candidate: Candidate, key: &SignedPublicKey, own: &Fingerprint) -> Result<()> {
    // Before parsing, because of the memory.
    if salt(&candidate.signature) != Some(&candidate.salt[..]) {
        return Err(Error::InvalidSignature);
    }
    let signature = parse(&candidate.signature).map_err(|_| Error::InvalidSignature)?;
    candidate.verify(key, &signature, false)?;
    intended_for(&signature, own)
}

/// What the packets around the literal data say about signatures.
pub(super) struct Signatures<'a> {
    certificate: Option<(&'a SignedPublicKey, Fingerprint)>,
    candidates: Vec<Candidate>,
    too_many: bool,
    /// There is a signature, from whomever.
    pub(super) found: bool,
}

impl<'a> Signatures<'a> {
    /// `certificate`: of the signer, and the own fingerprint. Without it signatures are only noticed.
    pub(super) fn new(certificate: Option<(&'a SignedPublicKey, Fingerprint)>) -> Self {
        Self {
            certificate,
            candidates: Vec::new(),
            too_many: false,
            found: false,
        }
    }

    fn add(&mut self, candidate: Option<Candidate>) {
        if self.candidates.len() < MAX_CANDIDATES {
            self.candidates.extend(candidate);
        } else {
            self.too_many |= candidate.is_some();
        }
    }

    /// One-pass signature before the data. Only one that names a key of the certificate is a candidate.
    pub(super) fn one_pass(
        &mut self,
        body: &mut impl BufRead,
        depth: u64,
    ) -> std::result::Result<(), Outcome> {
        let Some((key, _)) = &self.certificate else {
            return Ok(());
        };
        let body = start(body, MAX_ONE_PASS)?;
        let [6, typ, hash, algorithm, length, rest @ ..] = &body[..] else {
            return Ok(());
        };
        let Some((salt, rest)) = rest.split_at_checked(usize::from(*length)) else {
            return Ok(());
        };
        let named =
            |fingerprint: Fingerprint| rest.len() == 33 && fingerprint.as_bytes() == &rest[..32];
        if named(key.fingerprint()) || key.public_subkeys.iter().any(|s| named(s.fingerprint())) {
            self.add(Candidate::new(Some(depth), [*typ, *algorithm, *hash], salt));
        }
        Ok(())
    }

    /// Signature before the data (old style). Its issuer is only known after parsing, so each is a candidate.
    pub(super) fn before(&mut self, body: &mut impl BufRead) -> std::result::Result<(), Outcome> {
        self.found = true;
        if self.certificate.is_none() {
            return Ok(());
        }
        let body = start(body, MAX_SIGNATURE)?;
        let candidate = match (&body[..], salt(&body)) {
            ([_, typ, algorithm, hash, ..], Some(salt)) => {
                Candidate::new(None, [*typ, *algorithm, *hash], salt)
            }
            _ => None,
        };
        self.add(candidate.map(|mut candidate| {
            candidate.signature = body;
            candidate
        }));
        Ok(())
    }

    /// Signature after the data; it belongs to the one-pass signature with the same `depth`.
    pub(super) fn after(
        &mut self,
        body: &mut impl BufRead,
        depth: u64,
    ) -> std::result::Result<(), Outcome> {
        self.found = true;
        let candidate = self.candidates.iter_mut().find(|c| c.depth == Some(depth));
        if let Some(candidate) = candidate {
            candidate.signature = start(body, MAX_SIGNATURE)?;
        }
        Ok(())
    }

    /// The next part of the literal data.
    pub(super) fn update(&mut self, data: &[u8]) {
        for candidate in &mut self.candidates {
            candidate.update(data);
        }
    }

    /// One valid signature of the certificate is enough. Only for data authenticated to its end.
    pub(super) fn verify(self) -> Result<()> {
        let Some((key, own)) = self.certificate else {
            return Ok(());
        };
        if self.too_many {
            return Err(Error::InvalidInput {
                field: "too_many_signatures",
            });
        }
        if !self.found {
            return Err(Error::InvalidInput {
                field: "signature_missing",
            });
        }
        let candidates = self.candidates.into_iter();
        one_valid(candidates.map(|candidate| verify(candidate, key, &own)))
    }
}

/// Reads a packet body of at most `limit` bytes; a longer one gives nothing (the caller skips the rest).
fn start(body: &mut impl BufRead, limit: usize) -> std::result::Result<Vec<u8>, Outcome> {
    let mut data = Vec::with_capacity(limit + 1);
    match body.take(limit as u64 + 1).read_to_end(&mut data) {
        Ok(length) if length > limit => Ok(Vec::new()),
        Ok(_) => Ok(data),
        Err(error) => Err(read_failure(&error)),
    }
}

/// Salt of a v6 signature body: after both subpacket areas and two bytes of the hash. `None` also if the areas would
/// take too much memory when parsed.
fn salt(body: &[u8]) -> Option<&[u8]> {
    let mut rest = body.strip_prefix(&[6])?.get(3..)?;
    let mut count = 0;
    for _ in 0..2 {
        let (length, tail) = rest.split_first_chunk::<4>()?;
        let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
        let (area, tail) = tail.split_at_checked(length)?;
        count += subpackets(area)?;
        rest = tail;
    }
    let (length, rest) = rest.get(2..)?.split_first()?;
    rest.get(..usize::from(*length))
        .filter(|_| count <= MAX_SUBPACKETS)
}

/// Number of subpackets. `None`: damaged, or one is a signature with subpackets of its own.
fn subpackets(mut area: &[u8]) -> Option<usize> {
    const EMBEDDED: u8 = 32;
    let mut count = 0;
    while let Some((&first, rest)) = area.split_first() {
        let (length, rest) = match first {
            0..=191 => (usize::from(first), rest),
            192..=254 => {
                let (second, rest) = rest.split_first()?;
                let high = usize::from(first - 192) << 8;
                (high + usize::from(*second) + 192, rest)
            }
            255 => {
                let (length, rest) = rest.split_first_chunk::<4>()?;
                (usize::try_from(u32::from_be_bytes(*length)).ok()?, rest)
            }
        };
        // The high bit marks a critical one.
        if rest.first()? & 0x7F == EMBEDDED {
            return None;
        }
        area = rest.get(length..)?;
        count += 1;
    }
    Some(count)
}
