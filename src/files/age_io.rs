//! DE: Linux-first-Dateiadapter für das hybride age-Profil `mlkem768x25519`.
//! EN: Linux-first file adapter for the hybrid age profile `mlkem768x25519`.

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use age::{Decryptor, Encryptor};
use pqkeep_platform::{secret_heap, secret_stack};

use super::output::TempOutput;
use super::source_open::{self, Kind};
use crate::fsutil::OutputFile;
use crate::{Error, Result};

fn regular_file(path: &Path) -> Result<(File, u64)> {
    let (kind, identity, size) = source_open::observe(path)?;
    if kind != Kind::File {
        return Err(source_open::changed());
    }
    Ok((source_open::open_file(path, identity, size)?, size))
}

fn protected(f: impl FnOnce() -> bool, failure: Error) -> Result<()> {
    let result =
        secret_stack::run(512, || secret_heap::scope(4096, f)).map_err(|_| Error::MemoryLock)?;
    match result {
        Ok(true) => Ok(()),
        Ok(false) => Err(failure),
        Err(secret_heap::SecretHeapError::NotInstalled) => Err(Error::AllocatorMissing),
        Err(_) => Err(Error::MemoryLock),
    }
}

fn copy_bounded(mut source: impl Read, mut target: impl Write) -> std::io::Result<()> {
    let mut buffer = [0u8; 16384];
    loop {
        let count = source.read(&mut buffer)?;
        if count == 0 {
            return Ok(());
        }
        target.write_all(&buffer[..count])?;
    }
}

fn encrypt_inner(
    source: File,
    target: &mut OutputFile,
    recipients: &[age::pq::Recipient],
) -> std::result::Result<(), ()> {
    let encryptor = Encryptor::with_recipients(recipients.iter().map(|r| r as &dyn age::Recipient))
        .map_err(|_| ())?;
    let mut writer = encryptor.wrap_output(target).map_err(|_| ())?;
    copy_bounded(source, &mut writer).map_err(|_| ())?;
    let target = writer.finish().map_err(|_| ())?;
    target.sync_all().map_err(|_| ())
}

/// DE: Verschlüsselt eine reguläre Datei für mindestens einen hybriden age-Empfänger.
/// EN: Encrypts a regular file for at least one hybrid age recipient.
///
/// # Errors
/// DE/EN: Ungültige Empfänger, Quell-/Zielfehler oder gescheiterte Kryptooperation.
pub fn age_encrypt_file(source: &Path, target: &Path, recipients: &[&str]) -> Result<()> {
    if recipients.is_empty() || recipients.len() > 64 {
        return Err(Error::InvalidInput {
            field: "recipients",
        });
    }
    let recipients = recipients
        .iter()
        .map(|recipient| recipient.parse::<age::pq::Recipient>())
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| Error::InvalidInput { field: "recipient" })?;
    let (source, _) = regular_file(source)?;
    let (output, mut target_file) = TempOutput::file(target)?;
    protected(
        || encrypt_inner(source, &mut target_file, &recipients).is_ok(),
        Error::Crypto,
    )?;
    output.publish()
}

fn parse_identity(contents: &str) -> std::result::Result<age::pq::Identity, ()> {
    let mut lines = contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let identity = lines.next().ok_or(())?.parse().map_err(|_| ())?;
    if lines.next().is_some() {
        return Err(());
    }
    Ok(identity)
}

fn decrypt_inner(
    source: File,
    target: &mut OutputFile,
    key_file: File,
) -> std::result::Result<(), ()> {
    let mut encoded = String::new();
    key_file
        .take(4097)
        .read_to_string(&mut encoded)
        .map_err(|_| ())?;
    if encoded.len() > 4096 {
        return Err(());
    }
    let identity = parse_identity(&encoded)?;
    let decryptor = Decryptor::new(source).map_err(|_| ())?;
    let reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|_| ())?;
    copy_bounded(reader, &mut *target).map_err(|_| ())?;
    target.sync_all().map_err(|_| ())
}

/// DE: Entschlüsselt erst vollständig authentifiziert und veröffentlicht dann atomar.
/// EN: Decrypts through authenticated EOF before publishing atomically.
///
/// # Errors
/// DE/EN: Quell-/Zielfehler, ungültiger Schlüssel oder fehlgeschlagene Authentifizierung.
pub fn age_decrypt_file(source: &Path, target: &Path, identity_file: &Path) -> Result<()> {
    let (source, _) = regular_file(source)?;
    let (key_file, key_size) = regular_file(identity_file)?;
    crate::fs_policy::ensure_private(&key_file.metadata()?)?;
    if key_size > 4096 {
        return Err(Error::InvalidInput {
            field: "identity_file",
        });
    }
    let (output, mut target_file) = TempOutput::secret_file(target)?;
    protected(
        || decrypt_inner(source, &mut target_file, key_file).is_ok(),
        Error::Decrypt,
    )?;
    output.publish()
}
