//! RFC 9980 `OpenPGP` files (#479): export, decrypt, sign; see `pgp_encrypt.rs` for the rest. Secret work runs on a locked
//! stack/heap; outputs only after completion, never overwriting. Foreign data reaches rPGP only
//! after the pre-filter.

use std::fs::File;
use std::io::{BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::num::NonZero;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use pgp::composed::{Message, SignedPublicKey};
use pgp::types::{KeyDetails, Timestamp};
use secretrun::{Limits, Public};

use super::pgp_cert::{ARMOR, hex, load_certificate, refused, sign_into};
use super::pgp_filter::{self, Sealed};
use super::pgp_inner::Signatures;
use super::pgp_key::{PGP_HYBRID, PGP_HYBRID_LEVEL5};
use super::pgp_literal::copy_literal;
use super::pgp_seipd::decryptor;
use pqkeep_container::crypto::SecretBytes;
use pqkeep_container::crypto::guarded::{self, CRYPTO, OK, Outcome, io, outcome, protected};
use pqkeep_container::envelope::UnlockedKey;
use pqkeep_container::io::OutputFile;
use pqkeep_container::io::TempOutput;
use pqkeep_container::io::{regular_file, stamped_file};
use pqkeep_container::{Error, Result};

/// Decryption holds one AEAD chunk of up to 4 MiB (measured with it: about 210 KiB stack, 4.4 MiB heap).
const DECRYPT: Limits = Limits::kib(512, 5120);

pub(super) fn pgp_key(key: &UnlockedKey) -> Result<&SecretBytes> {
    if [PGP_HYBRID, PGP_HYBRID_LEVEL5].contains(&key.algorithm) {
        Ok(key.secret())
    } else {
        Err(Error::InvalidInput { field: "key" })
    }
}

/// Seconds since 1970 from `created_utc` (`YYYY-MM-DDThh:mm:ssZ`).
///
/// # Errors
/// Invalid time.
pub fn created_secs(created_utc: &str) -> Result<u32> {
    let secs = pqkeep_container::envelope::time::parse_rfc3339(created_utc)?;
    u32::try_from(secs).map_err(|_| Error::InvalidInput {
        field: "created_utc",
    })
}

/// Longest and recommended validity of a certificate in days: NIST SP 800-57 (5.3.6) gives encryption keys 1–2 years.
pub const MAX_VALID_DAYS: u32 = 730;

/// End in `valid_days` days (seconds since 1970) and the time from `created` until then.
fn validity(created: u32, valid_days: u32) -> Result<(u32, NonZero<u32>)> {
    let end = Some(valid_days)
        .filter(|days| (1..=MAX_VALID_DAYS).contains(days))
        .and_then(|days| Timestamp::now().as_secs().checked_add(days * 86_400));
    end.and_then(|end| Some((end, NonZero::new(end.checked_sub(created)?)?)))
        .ok_or(Error::InvalidInput {
            field: "valid_days",
        })
}

/// Export the public certificate (ASCII armor) from the container. It expires `valid_days` days from now (1 to
/// [`MAX_VALID_DAYS`]); the end is returned in seconds since 1970. A later export extends it, the fingerprint stays the
/// same.
///
/// The key file does not store the end: decrypting and signing work on.
///
/// # Errors
/// Wrong key type, `valid_days` out of range or ending before `created`, target exists, memory lock.
pub fn pgp_export(
    key: &UnlockedKey,
    created: u32,
    user_id: &str,
    valid_days: u32,
    target: &Path,
) -> Result<u32> {
    let secret = pgp_key(key)?;
    let (end, lifetime) = validity(created, valid_days)?;
    let (output, mut file) = TempOutput::file(target)?;
    protected(
        (secret, Public((&mut file, created, user_id, lifetime))),
        |(secret, Public((file, created, user_id, lifetime)))| {
            let signed =
                crate::pgp_key::signed_key(secret.expose(), created, user_id, Some(lifetime));
            let Ok(signed) = signed else {
                return CRYPTO;
            };
            let armored = signed.to_public_key().to_armored_string(ARMOR);
            let Ok(armored) = armored else { return CRYPTO };
            match file
                .write_all(armored.as_bytes())
                .and_then(|()| file.sync_all())
            {
                Ok(()) => OK,
                Err(error) => io(&error),
            }
        },
        Error::Crypto,
    )?;
    output.publish()?;
    Ok(end)
}

/// What [`pgp_decrypt_file`] found out about a decrypted message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
#[non_exhaustive]
pub struct Decrypted {
    /// The message contains a signature. It was **not** verified: nothing is known about the sender.
    pub unverified_signature: bool,
}

fn decrypt_inner(
    (source, sealed): (File, &Sealed),
    target: &mut OutputFile,
    secret: &[u8],
    created: u32,
    (certificate, report): (Option<&SignedPublicKey>, &mut Result<bool>),
) -> Outcome {
    let Ok(key) = crate::pgp_key::signed_key(secret, created, "pqkeep", None) else {
        return CRYPTO;
    };
    // Neither skipped packets nor anything behind the encrypted data reaches rPGP.
    let size = sealed.end - sealed.start;
    let source = (&sealed.recipients[..]).chain(BufReader::new(source).take(size));
    let Ok(message) = Message::from_bytes(source) else {
        return CRYPTO;
    };
    let verified = AtomicBool::new(false);
    let Some(plaintext) = decryptor(message, &key, size, &verified) else {
        return CRYPTO;
    };
    let mut signatures = Signatures::new(certificate.map(|c| (c, key.fingerprint())));
    let outcome = copy_literal(plaintext, target, &mut signatures);
    if outcome != OK {
        return outcome;
    }
    if !verified.load(Ordering::SeqCst) {
        return CRYPTO;
    }
    let found = signatures.found;
    *report = signatures.verify().map(|()| found);
    if report.is_err() {
        return OK;
    }
    target.sync_all().map_or_else(|e| io(&e), |()| OK)
}

/// rPGP reports authentication and framing failures as read errors: damaged file. Others: I/O.
pub(super) fn read_failure(error: &std::io::Error) -> Outcome {
    if is_damage(error) { CRYPTO } else { io(error) }
}

fn is_damage(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::Other
            | ErrorKind::InvalidInput
            | ErrorKind::InvalidData
            | ErrorKind::UnexpectedEof
    )
}

/// Decrypts after the pre-filter; publishes only after the authenticated end. Signatures inside the message are
/// not verified, only reported.
///
/// # Errors
/// Not allowed, wrong key or tampering ([`Error::Decrypt`]), I/O errors.
pub fn pgp_decrypt_file(
    source: &Path,
    target: &Path,
    key: &UnlockedKey,
    created: u32,
) -> Result<Decrypted> {
    decrypt(source, target, key, created, None).map(|(unverified_signature, _)| Decrypted {
        unverified_signature,
    })
}

/// Like [`pgp_decrypt_file`], but the message must contain a valid signature of `certificate`, by the rules of
/// [`pgp_verify_file`](crate::pgp_verify_file); otherwise there is no output. Returns the fingerprint of the
/// certificate. Signatures of others are ignored. A signature that names recipients must name the certificate of `key`.
///
/// # Errors
/// Like [`pgp_decrypt_file`] and [`pgp_verify_file`](crate::pgp_verify_file); also [`Error::InvalidInput`]
/// `signature_missing` (none in the message), `not_intended_recipient` (made for others) and `too_many_signatures`
/// (more than 16 that may be from `certificate`).
pub fn pgp_decrypt_verify_file(
    source: &Path,
    target: &Path,
    key: &UnlockedKey,
    created: u32,
    certificate: &Path,
) -> Result<String> {
    decrypt(source, target, key, created, Some(certificate)).map(|(_, fingerprint)| fingerprint)
}

/// Says whether there is a signature. With a certificate only a verified one gives an output; its fingerprint follows.
fn decrypt(
    source: &Path,
    target: &Path,
    key: &UnlockedKey,
    created: u32,
    certificate: Option<&Path>,
) -> Result<(bool, String)> {
    let certificate = certificate.map(load_certificate).transpose()?;
    let secret = pgp_key(key)?;
    let (mut file, size) = regular_file(source)?;
    let sealed = pgp_filter::message(&mut file, size)?.map_err(refused)?;
    // Same handle, no second open by name (otherwise an unchecked replacement would reach rPGP).
    file.seek(SeekFrom::Start(sealed.start))?;
    let (output, mut target_file) = TempOutput::secret_file(target)?;
    // Fails closed: nothing is published unless the signatures were looked at.
    let mut report = Err(Error::InvalidSignature);
    let check = (certificate.as_ref(), &mut report);
    let shared = ((file, &sealed), &mut target_file, created, check);
    let code = guarded::run(
        DECRYPT,
        (secret, Public(shared)),
        |(secret, Public((source, target, created, check)))| {
            decrypt_inner(source, target, secret.expose(), created, check)
        },
    )?;
    outcome(code, Error::Decrypt)?;
    let found = report?;
    output.publish()?;
    let fingerprint = certificate.map(|c| hex(c.fingerprint().as_bytes()));
    Ok((found, fingerprint.unwrap_or_default()))
}

/// Detached signature over a file.
///
/// # Errors
/// Wrong key type, source/target errors, memory lock.
pub fn pgp_sign_file(source: &Path, target: &Path, key: &UnlockedKey, created: u32) -> Result<()> {
    let secret = pgp_key(key)?;
    let (source, stamp) = stamped_file(source)?;
    let (output, mut file) = TempOutput::file(target)?;
    protected(
        (secret, Public((&source, &mut file, created))),
        |(secret, Public((source, file, created)))| {
            let signed = crate::pgp_key::signed_key(secret.expose(), created, "pqkeep", None);
            let Ok(signed) = signed else {
                return CRYPTO;
            };
            match sign_into(&signed, BufReader::new(source), &mut *file)
                .and_then(|()| file.sync_all())
            {
                Ok(()) => OK,
                Err(error) => io(&error),
            }
        },
        Error::Crypto,
    )?;
    stamp.ensure_unchanged(&source)?;
    output.publish()
}
