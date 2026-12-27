//! RFC 9980 `OpenPGP` files (#479): export, encrypt/decrypt, sign. Secret work runs on a locked
//! stack/heap; outputs only after completion, never overwriting. Foreign data reaches rPGP only
//! after the pre-filter.

use std::fs::File;
use std::io::{BufReader, ErrorKind, Read, Seek, Write};
use std::path::Path;

use pgp::composed::{ArmorOptions, Message, MessageBuilder, SignedPublicSubKey};
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::Password;
use secretrun::Public;

use super::pgp_cert::{encryption_subkey, load_certificate, refused, sign_into};
use super::pgp_filter;
use pqkeep_container::crypto::SecretBytes;
use pqkeep_container::crypto::guarded::{CRYPTO, OK, Outcome, io, protected};
use pqkeep_container::envelope::UnlockedKey;
use pqkeep_container::io::OutputFile;
use pqkeep_container::io::TempOutput;
use pqkeep_container::io::{regular_file, stamped_file};
use pqkeep_container::{Error, Result};

/// Pre-filter reads at most this prefix.
const PREFIX: usize = 1024 * 1024;

fn pgp_key(key: &UnlockedKey) -> Result<&SecretBytes> {
    if key.algorithm == crate::pgp_key::PGP_HYBRID {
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

/// Export the public certificate (ASCII armor) from the container.
///
/// # Errors
/// Wrong key type, target exists, memory lock.
pub fn pgp_export(key: &UnlockedKey, created: u32, user_id: &str, target: &Path) -> Result<()> {
    let secret = pgp_key(key)?;
    let (output, mut file) = TempOutput::file(target)?;
    protected(
        (secret, Public((&mut file, created, user_id))),
        |(secret, Public((file, created, user_id)))| {
            let signed = crate::pgp_key::signed_key(secret.expose(), created, user_id);
            let Ok(signed) = signed else {
                return CRYPTO;
            };
            let armored = signed
                .to_public_key()
                .to_armored_string(ArmorOptions::default());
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
    output.publish()
}

fn encrypt_inner(
    source: &File,
    target: &mut OutputFile,
    recipients: &[&SignedPublicSubKey],
) -> Outcome {
    let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
    let mut builder = MessageBuilder::from_reader("", BufReader::new(source)).seipd_v2(
        &mut rng,
        SymmetricKeyAlgorithm::AES256,
        AeadAlgorithm::Ocb,
        ChunkSize::default(),
    );
    for sub in recipients {
        if builder.encrypt_to_key(&mut rng, sub).is_err() {
            return CRYPTO;
        }
    }
    match builder.to_writer(&mut rng, &mut *target) {
        Ok(()) => target.sync_all().map_or_else(|e| io(&e), |()| OK),
        Err(pgp::errors::Error::IO { source, .. }) => io(&source),
        Err(_) => CRYPTO,
    }
}

/// Encrypts a regular file for 1–64 RFC 9980 certificates (binary, SEIPD v2).
///
/// # Errors
/// Certificate not allowed or invalid, source/target errors, memory lock.
pub fn pgp_encrypt_file(source: &Path, target: &Path, certificates: &[&Path]) -> Result<()> {
    if certificates.is_empty() || certificates.len() > 64 {
        return Err(Error::InvalidInput {
            field: "recipients",
        });
    }
    let certificates = certificates
        .iter()
        .map(|path| load_certificate(path))
        .collect::<Result<Vec<_>>>()?;
    // Every recipient needs a usable subkey.
    let recipients = certificates
        .iter()
        .map(encryption_subkey)
        .collect::<Result<Vec<_>>>()?;
    let (source, stamp) = stamped_file(source)?;
    let (output, mut file) = TempOutput::file(target)?;
    protected(
        Public((&source, &mut file, &recipients)),
        |Public((source, target, recipients))| encrypt_inner(source, target, recipients),
        Error::Crypto,
    )?;
    stamp.ensure_unchanged(&source)?;
    output.publish()
}

fn decrypt_inner(source: File, target: &mut OutputFile, secret: &[u8], created: u32) -> Outcome {
    let Ok(key) = crate::pgp_key::signed_key(secret, created, "pqkeep") else {
        return CRYPTO;
    };
    let Ok(message) = Message::from_bytes(BufReader::new(source)) else {
        return CRYPTO;
    };
    let Ok(mut message) = message.decrypt(&Password::empty(), &key) else {
        return CRYPTO;
    };
    // No compression (decompression bombs).
    if message.is_compressed() {
        return CRYPTO;
    }
    let mut buffer = [0u8; 16384];
    loop {
        let count = match message.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) => return read_failure(&error),
        };
        if let Err(error) = target.write_all(&buffer[..count]) {
            return io(&error);
        }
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

/// Decrypts after the pre-filter; publishes only after the authenticated end.
///
/// # Errors
/// Not allowed, wrong key or tampering ([`Error::Decrypt`]), I/O errors.
pub fn pgp_decrypt_file(
    source: &Path,
    target: &Path,
    key: &UnlockedKey,
    created: u32,
) -> Result<()> {
    let secret = pgp_key(key)?;
    let (mut file, size) = regular_file(source)?;
    let mut prefix = Vec::new();
    (&mut file).take(PREFIX as u64).read_to_end(&mut prefix)?;
    pgp_filter::check_message_prefix(&prefix, size).map_err(refused)?;
    // Same handle, no second open by name (otherwise an unchecked replacement would reach rPGP).
    file.rewind()?;
    let (output, mut target_file) = TempOutput::secret_file(target)?;
    protected(
        (secret, Public((file, &mut target_file, created))),
        |(secret, Public((source, target, created)))| {
            decrypt_inner(source, target, secret.expose(), created)
        },
        Error::Decrypt,
    )?;
    output.publish()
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
            let signed = crate::pgp_key::signed_key(secret.expose(), created, "pqkeep");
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
