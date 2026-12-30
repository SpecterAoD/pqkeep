//! `OpenPGP` certificates and signatures (#479): read armor, hand certificates to rPGP only after
//! the pre-filter, choose the recipient subkey, sign.

use std::io::{Read, Write};
use std::path::Path;

use base64ct::{Base64, Encoding};
use pgp::composed::{
    ArmorOptions, Deserializable, DetachedSignature, SignedPublicKey, SignedPublicSubKey,
    SubpacketConfig,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{Subpacket, SubpacketData};
use pgp::types::{Fingerprint, KeyDetails, Password, Timestamp};

use super::pgp_filter::{self, ENCRYPTION, Refusal};
use super::pgp_signer::HedgedSigner;
use super::pgp_validity::{self as validity, Problem};
use pqkeep_container::{Error, Result};

/// Maximum certificate or signature size.
pub const MAX_SMALL: u64 = 1024 * 1024;

pub(super) fn refused(refusal: Refusal) -> Error {
    match refusal {
        Refusal::Unsupported(_) => Error::Unsupported,
        Refusal::Malformed(_) => Error::InvalidInput { field: "openpgp" },
    }
}

pub(super) fn rpgp(_: pgp::errors::Error) -> Error {
    Error::InvalidInput { field: "openpgp" }
}

/// Binary or ASCII armor; armor is decoded strictly (checksum line optional).
///
/// # Errors
/// No valid armor.
pub fn dearmor(data: &[u8]) -> Result<Vec<u8>> {
    if data.first().is_some_and(|b| b & 0x80 != 0) {
        return Ok(data.to_vec());
    }
    let text = std::str::from_utf8(data).map_err(|_| Error::InvalidInput { field: "armor" })?;
    let mut lines = text.lines().map(str::trim_end);
    lines
        .find(|l| l.starts_with("-----BEGIN PGP ") && l.ends_with("-----"))
        .ok_or(Error::InvalidInput { field: "armor" })?;
    let mut body = String::new();
    let mut headers = true;
    for line in lines {
        if line.starts_with("-----END PGP ") {
            return Base64::decode_vec(&body).map_err(|_| Error::InvalidInput { field: "armor" });
        }
        if headers {
            headers = !line.is_empty() && line.contains(": ");
            if headers || line.is_empty() {
                continue;
            }
        }
        if !line.starts_with('=') {
            body.push_str(line);
        }
    }
    Err(Error::InvalidInput { field: "armor" })
}

pub(super) fn small_file(path: &Path) -> Result<Vec<u8>> {
    let (mut file, size) = pqkeep_container::io::regular_file(path)?;
    if size > MAX_SMALL {
        return Err(Error::InvalidInput { field: "openpgp" });
    }
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;
    dearmor(&data)
}

/// Load a certificate: pre-filter, rPGP, verify self-signatures.
///
/// # Errors
/// Algorithm not allowed, certificate broken or not validly signed.
pub fn load_certificate(path: &Path) -> Result<SignedPublicKey> {
    let data = small_file(path)?;
    let data = pgp_filter::certificate(&data).map_err(refused)?;
    let mut key = SignedPublicKey::from_bytes(&data[..]).map_err(rpgp)?;
    // Only the key itself can revoke it (RFC 9580, 5.2.4); a revocation made by someone else is ignored (5.2.5).
    let primary = &key.primary_key;
    let revocations = &mut key.details.revocation_signatures;
    revocations.retain(|revocation| revocation.verify_key(primary).is_ok());
    key.verify_bindings().map_err(rpgp)?;
    Ok(key)
}

fn unusable(problem: Problem) -> Error {
    Error::InvalidInput {
        field: match problem {
            Problem::Revoked => "certificate_revoked",
            Problem::Expired => "certificate_expired",
            Problem::Early => "certificate_time",
        },
    }
}

/// First RFC 9980 encryption subkey valid now; the primary key must be valid too.
///
/// # Errors
/// Expired, revoked or not valid yet (`certificate_*`); without a suitable subkey
/// [`Error::Unsupported`].
pub fn encryption_subkey(key: &SignedPublicKey) -> Result<&SignedPublicSubKey> {
    let now = Timestamp::now().as_secs().into();
    let primary = validity::primary(key, now).ok_or_else(|| {
        if validity::only_revoked(key) {
            unusable(Problem::Revoked)
        } else {
            Error::Unsupported
        }
    })?;
    primary.now(now).map_err(unusable)?;
    let mut failure = Error::Unsupported;
    for sub in &key.public_subkeys {
        if !ENCRYPTION.contains(&u8::from(sub.key.algorithm())) {
            continue;
        }
        let Some(state) = validity::subkey(sub, now) else {
            continue;
        };
        if !(state.flags.encrypt_comms() || state.flags.encrypt_storage()) {
            continue;
        }
        match state.now(now) {
            Ok(()) => return Ok(sub),
            // Report the first reason.
            Err(problem) if failure == Error::Unsupported => failure = unusable(problem),
            Err(_) => {}
        }
    }
    Err(failure)
}

/// Issuer, time and the intended recipients, all hashed; time and recipients critical (RFC 9580, 5.2.3.11 and 5.2.3.36).
/// With 64 recipients the signature is still one that `pgp_inner.rs` accepts.
pub(super) fn signature_subpackets(
    issuer: Fingerprint,
    recipients: impl IntoIterator<Item = Fingerprint>,
) -> pgp::errors::Result<SubpacketConfig> {
    let mut hashed = vec![
        Subpacket::regular(SubpacketData::IssuerFingerprint(issuer))?,
        Subpacket::critical(SubpacketData::SignatureCreationTime(Timestamp::now()))?,
    ];
    for recipient in recipients {
        let recipient = SubpacketData::IntendedRecipientFingerprint(recipient);
        hashed.push(Subpacket::critical(recipient)?);
    }
    Ok(SubpacketConfig::UserDefined {
        hashed,
        unhashed: vec![],
    })
}

/// Detached signature (SHA3-512) over a source, ASCII armor.
pub(super) fn sign_into(
    key: &pgp::composed::SignedSecretKey,
    source: impl Read,
    mut out: impl Write,
) -> std::io::Result<()> {
    let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
    let subpackets =
        signature_subpackets(key.primary_key.fingerprint(), []).map_err(std::io::Error::other)?;
    let signature = DetachedSignature::sign_binary_data_with_subpackets(
        &mut rng,
        &HedgedSigner(&key.primary_key),
        &Password::empty(),
        HashAlgorithm::Sha3_512,
        source,
        subpackets,
    )
    .map_err(std::io::Error::other)?;
    let armored = signature
        .to_armored_string(ARMOR)
        .map_err(std::io::Error::other)?;
    out.write_all(armored.as_bytes())
}

/// RFC 9580, 6.1: no CRC24 line after version 6 certificates and signatures.
pub(super) const ARMOR: ArmorOptions<'static> = ArmorOptions {
    headers: None,
    include_checksum: false,
};

/// Lowercase hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}
