//! Verify detached `OpenPGP` signatures (#479) and evaluate expiry and revocation (#499).

use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use pgp::composed::{SignedPublicKey, SignedPublicSubKey};
use pgp::packet::{Signature, SignatureVersionSpecific, SubpacketData};
use pgp::types::{Fingerprint, KeyDetails, Timestamp};

use super::pgp_candidate::{Candidate, MAX_CANDIDATES, one_valid, parse};
use super::pgp_cert::{hex, load_certificate, refused, small_file};
use super::pgp_filter::{self, SIGNING};
use super::pgp_validity::{self as validity, Made, Problem, Validity};
use pqkeep_container::{Error, Result};

fn problem(problem: Problem) -> Error {
    Error::InvalidInput {
        field: match problem {
            Problem::Revoked => "signer_revoked",
            Problem::Expired => "signer_expired",
            Problem::Early => "signature_time",
        },
    }
}

/// Verifies a detached signature over `source` with the certificate. What counts is whether the key was valid
/// when the signature was made; a revocation as compromised or without a reason invalidates older ones too.
///
/// Of several signatures one valid is enough. Those that are not allowed, damaged or of someone else are ignored.
/// Without a valid one the first reason that says more than "invalid" is reported; if none could be parsed, the reason
/// of the first.
///
/// # Errors
/// Not allowed, broken or invalid ([`Error::InvalidSignature`]); expired, revoked or
/// implausible time ([`Error::InvalidInput`]: `signer_expired`,
/// `signer_revoked`, `signature_expired`, `signature_time`); made for the recipients of an encrypted message
/// (`signature_for_message`); more than 16 that name a key of the certificate (`too_many_signatures`).
pub fn pgp_verify_file(source: &Path, signature: &Path, certificate: &Path) -> Result<String> {
    verify(source, signature, certificate, false)
}

/// Like [`pgp_verify_file`], but the key must also still be valid now.
///
/// # Errors
/// Like [`pgp_verify_file`].
pub fn pgp_verify_file_strict(
    source: &Path,
    signature: &Path,
    certificate: &Path,
) -> Result<String> {
    verify(source, signature, certificate, true)
}

fn verify(source: &Path, signature: &Path, certificate: &Path, strict: bool) -> Result<String> {
    let key = load_certificate(certificate)?;
    let data = small_file(signature)?;
    let (mut failure, mut parsed, mut candidates) = (None, false, Vec::new());
    for body in pgp_filter::signatures(&data).map_err(refused)? {
        match body.map_err(refused).and_then(parse) {
            Ok(signature) => {
                parsed = true;
                candidates.extend(candidate(&key, signature));
            }
            // Ignored (RFC 9580, 5.2.5) unless there is nothing else.
            Err(error) => failure = failure.or(Some(error)),
        }
        if candidates.len() > MAX_CANDIDATES {
            return Err(Error::InvalidInput {
                field: "too_many_signatures",
            });
        }
    }
    if let Some(failure) = failure.filter(|_| !parsed) {
        return Err(failure);
    }
    let (source, _) = pqkeep_container::io::regular_file(source)?;
    // `candidate` drops the reason if the certificate cannot verify anything.
    primary(&key, Timestamp::now().as_secs().into())?;
    if !candidates.is_empty() {
        hash(source, &mut candidates).map_err(|_| Error::InvalidSignature)?;
    }
    one_valid(candidates.into_iter().map(|(candidate, signature)| {
        candidate.verify(&key, &signature, strict)?;
        // Valid only inside a message encrypted to one of the recipients (RFC 9580, 5.2.3.36).
        if intended_recipients(&signature)?.next().is_some() {
            return Err(Error::InvalidInput {
                field: "signature_for_message",
            });
        }
        Ok(())
    }))?;
    Ok(hex(key.fingerprint().as_bytes()))
}

/// `None`: names no signing key of the certificate, or nothing rPGP would accept.
fn candidate(key: &SignedPublicKey, signature: Signature) -> Option<(Candidate, Signature)> {
    Signer::find(key, &signature).ok()?;
    let config = signature.config()?;
    let SignatureVersionSpecific::V6 { salt } = &config.version_specific else {
        return None;
    };
    let kind = [
        config.typ.into(),
        config.pub_alg.into(),
        config.hash_alg.into(),
    ];
    let candidate = Candidate::new(None, kind, salt)?;
    Some((candidate, signature))
}

fn hash(source: impl Read, candidates: &mut [(Candidate, Signature)]) -> std::io::Result<()> {
    let mut source = BufReader::new(source);
    loop {
        let data = source.fill_buf()?;
        if data.is_empty() {
            return Ok(());
        }
        for (candidate, _) in &mut *candidates {
            candidate.update(data);
        }
        let length = data.len();
        source.consume(length);
    }
}

fn primary(key: &SignedPublicKey, now: u64) -> Result<Validity> {
    validity::primary(key, now).ok_or_else(|| {
        if validity::only_revoked(key) {
            problem(Problem::Revoked)
        } else {
            Error::InvalidSignature
        }
    })
}

/// The key of a certificate that a signature names as issuer, with its validity.
pub(super) struct Signer<'a> {
    now: u64,
    primary: Validity,
    /// `None`: the primary key signs.
    pub(super) subkey: Option<(&'a SignedPublicSubKey, Validity)>,
}

impl<'a> Signer<'a> {
    /// Does not verify the signature.
    pub(super) fn find(key: &'a SignedPublicKey, signature: &Signature) -> Result<Self> {
        let now = Timestamp::now().as_secs().into();
        let primary = primary(key, now)?;
        let by_primary = names(signature, &key.primary_key.fingerprint()) && primary.flags.sign();
        let subkey = if by_primary {
            None
        } else {
            Some(signing_subkey(key, signature, now).ok_or(Error::InvalidSignature)?)
        };
        Ok(Self {
            now,
            primary,
            subkey,
        })
    }

    /// Time of the signature and validity of the keys; `strict`: they must also be valid now.
    pub(super) fn in_time(&self, signature: &Signature, strict: bool) -> Result<()> {
        let made = match validity::made(signature, self.now) {
            Made::At(made) => made,
            Made::Expired => {
                return Err(Error::InvalidInput {
                    field: "signature_expired",
                });
            }
            Made::Implausible => return Err(problem(Problem::Early)),
        };
        let subkey = self.subkey.as_ref().map(|(_, state)| state);
        for state in std::iter::once(&self.primary).chain(subkey) {
            if strict {
                state.now(self.now).map_err(problem)?;
            }
            state.at(made, self.now).map_err(problem)?;
        }
        Ok(())
    }
}

/// The recipients a signature names. Only hashed subpackets are signed.
fn intended_recipients(signature: &Signature) -> Result<impl Iterator<Item = &Fingerprint>> {
    let config = signature.config().ok_or(Error::InvalidSignature)?;
    Ok(config
        .hashed_subpackets
        .iter()
        .filter_map(|subpacket| match &subpacket.data {
            SubpacketData::IntendedRecipientFingerprint(recipient) => Some(recipient),
            _ => None,
        }))
}

/// A signature that names recipients only counts for them: otherwise one of them could encrypt it again for someone
/// else (RFC 9580, 5.2.3.36). `own`: fingerprint of the primary key.
pub(super) fn intended_for(signature: &Signature, own: &Fingerprint) -> Result<()> {
    let mut recipients = intended_recipients(signature)?.peekable();
    if recipients.peek().is_none() || recipients.any(|recipient| recipient == own) {
        return Ok(());
    }
    Err(Error::InvalidInput {
        field: "not_intended_recipient",
    })
}

fn names(signature: &Signature, fingerprint: &Fingerprint) -> bool {
    signature.issuer_fingerprint().contains(&fingerprint)
}

/// Signing subkey named as issuer: RFC 9980 algorithm, newest binding with the sign flag (back signature
/// checked by `verify_bindings` on load).
fn signing_subkey<'a>(
    key: &'a SignedPublicKey,
    signature: &Signature,
    now: u64,
) -> Option<(&'a SignedPublicSubKey, Validity)> {
    key.public_subkeys
        .iter()
        .filter(|sub| {
            let algorithm = u8::from(sub.key.algorithm());
            SIGNING.contains(&algorithm)
                && signature.config().map(|c| u8::from(c.pub_alg)) == Some(algorithm)
                && names(signature, &sub.key.fingerprint())
        })
        .find_map(|sub| {
            let state = validity::subkey(sub, now)?;
            state.flags.sign().then_some((sub, state))
        })
}
