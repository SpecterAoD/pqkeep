//! Verify detached `OpenPGP` signatures (#479) and evaluate expiry and revocation (#499).

use std::path::Path;

use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey, SignedPublicSubKey};
use pgp::packet::{Signature, SubpacketData};
use pgp::types::{Fingerprint, KeyDetails, Timestamp};

use super::pgp_cert::{hex, load_certificate, refused, rpgp, small_file};
use super::pgp_filter::{self, Kind, SIGNING};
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
/// # Errors
/// Not allowed, broken or invalid ([`Error::InvalidSignature`]); expired, revoked or
/// implausible time ([`Error::InvalidInput`]: `signer_expired`,
/// `signer_revoked`, `signature_expired`, `signature_time`); made for the recipients of an encrypted message
/// (`signature_for_message`).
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
    pgp_filter::check(&data, Kind::Signature).map_err(refused)?;
    let sig = DetachedSignature::from_bytes(&data[..])
        .map_err(rpgp)?
        .signature;
    let (source, _) = pqkeep_container::io::regular_file(source)?;
    let source = std::io::BufReader::new(source);
    let signer = Signer::find(&key, &sig)?;
    // The signature itself first, then the times.
    match &signer.subkey {
        None => sig.verify(&key.primary_key, source),
        Some((subkey, _)) => sig.verify(&subkey.key, source),
    }
    .map_err(|_| Error::InvalidSignature)?;
    signer.in_time(&sig, strict)?;
    // Valid only inside a message encrypted to one of the recipients (RFC 9580, 5.2.3.36).
    if intended_recipients(&sig)?.next().is_some() {
        return Err(Error::InvalidInput {
            field: "signature_for_message",
        });
    }
    Ok(hex(key.fingerprint().as_bytes()))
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
        let primary = validity::primary(key, now).ok_or(Error::InvalidSignature)?;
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
