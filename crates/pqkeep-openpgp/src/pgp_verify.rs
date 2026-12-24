//! DE: Abgetrennte `OpenPGP`-Signaturen prüfen (#479) und dabei Ablauf und Widerruf auswerten (#499).
//! EN: Verify detached `OpenPGP` signatures (#479) and evaluate expiry and revocation (#499).

use std::path::Path;

use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey, SignedPublicSubKey};
use pgp::packet::Signature;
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

/// DE: Prüft eine abgetrennte Signatur über `source` mit dem Zertifikat. Maßgeblich ist, ob der Schlüssel galt,
///     als die Signatur entstand; ein Widerruf als kompromittiert oder ohne Grund entwertet auch ältere.
/// EN: Verifies a detached signature over `source` with the certificate. What counts is whether the key was valid
///     when the signature was made; a revocation as compromised or without a reason invalidates older ones too.
///
/// # Errors
/// DE/EN: Nicht zugelassen, kaputt oder ungültig ([`Error::InvalidSignature`]); abgelaufen, widerrufen oder
/// unplausible Zeit / expired, revoked or implausible time ([`Error::InvalidInput`]: `signer_expired`,
/// `signer_revoked`, `signature_expired`, `signature_time`).
pub fn pgp_verify_file(source: &Path, signature: &Path, certificate: &Path) -> Result<String> {
    verify(source, signature, certificate, false)
}

/// DE: Wie [`pgp_verify_file`], der Schlüssel muss aber auch jetzt noch gültig sein.
/// EN: Like [`pgp_verify_file`], but the key must also still be valid now.
///
/// # Errors
/// DE/EN: Wie / as [`pgp_verify_file`].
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
    let now = Timestamp::now().as_secs().into();
    let primary = validity::primary(&key, now).ok_or(Error::InvalidSignature)?;
    // DE/EN: Erst die Signatur selbst, dann die Zeiten / the signature itself first, then the times.
    let (verified, sub) = if names(&sig, &key.primary_key.fingerprint()) && primary.flags.sign() {
        (sig.verify(&key.primary_key, source), None)
    } else {
        let (sub, state) = signing_subkey(&key, &sig, now).ok_or(Error::InvalidSignature)?;
        (sig.verify(&sub.key, source), Some(state))
    };
    verified.map_err(|_| Error::InvalidSignature)?;
    let made = match validity::made(&sig, now) {
        Made::At(made) => made,
        Made::Expired => {
            return Err(Error::InvalidInput {
                field: "signature_expired",
            });
        }
        Made::Implausible => return Err(problem(Problem::Early)),
    };
    for state in std::iter::once(&primary).chain(&sub) {
        if strict {
            state.now(now).map_err(problem)?;
        }
        state.at(made, now).map_err(problem)?;
    }
    Ok(hex(key.fingerprint().as_bytes()))
}

fn names(signature: &Signature, fingerprint: &Fingerprint) -> bool {
    signature.issuer_fingerprint().contains(&fingerprint)
}

/// DE: Signier-Unterschlüssel, den die Signatur als Aussteller nennt: RFC-9980-Verfahren, neueste Bindung mit
/// Signier-Flag (Rückbindung prüft `verify_bindings` beim Laden).
/// EN: Signing subkey named as issuer: RFC 9980 algorithm, newest binding with the sign flag (back signature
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
