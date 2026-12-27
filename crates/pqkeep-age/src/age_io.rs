//! Linux-first file adapter for the hybrid age profile `mlkem768x25519`.

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::path::Path;

use age::{Decryptor, Encryptor};
use secretrun::Public;

use pqkeep_container::crypto::SecretBytes;
use pqkeep_container::crypto::guarded::{self, CRYPTO, OK, Outcome, io, outcome, protected};
use pqkeep_container::envelope::UnlockedKey;
use pqkeep_container::io::OutputFile;
use pqkeep_container::io::TempOutput;
use pqkeep_container::io::{regular_file, stamped_file};
use pqkeep_container::{Error, Result};

pub(crate) fn copy_bounded(mut source: impl Read, mut target: impl Write) -> std::io::Result<()> {
    let mut buffer = [0u8; 16384];
    loop {
        let count = source.read(&mut buffer)?;
        if count == 0 {
            return Ok(());
        }
        target.write_all(&buffer[..count])?;
    }
}

/// Accepts every write completely: the header writer of age reports a short write as an unspecific
/// error, which would hide the real cause (e.g. `StorageFull`), and does not retry an interrupted one.
struct WholeWrites<'a>(&'a mut OutputFile);

impl Write for WholeWrites<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.write_all(data)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

fn encrypt_inner(
    source: &File,
    target: &mut OutputFile,
    recipients: &[age::pq::Recipient],
) -> Outcome {
    let Ok(encryptor) =
        Encryptor::with_recipients(recipients.iter().map(|r| r as &dyn age::Recipient))
    else {
        return CRYPTO;
    };
    // From here on all failures are I/O.
    let written = encryptor
        .wrap_output(WholeWrites(target))
        .and_then(|mut writer| {
            copy_bounded(source, &mut writer)?;
            writer.finish()?.0.sync_all()
        });
    written.map_or_else(|error| io(&error), |()| OK)
}

/// Encrypts a regular file for at least one hybrid age recipient.
///
/// # Errors
/// Invalid recipients, source/target errors or a failed crypto operation.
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
    let (source, stamp) = stamped_file(source)?;
    let (output, mut target_file) = TempOutput::file(target)?;
    protected(
        Public((&source, &mut target_file, &recipients)),
        |Public((source, target, recipients))| encrypt_inner(source, target, recipients),
        Error::Crypto,
    )?;
    stamp.ensure_unchanged(&source)?;
    output.publish()
}

pub(crate) fn age_error(error: age::DecryptError) -> Outcome {
    match error {
        // A truncated header/nonce is a damaged file (exit 3), not a file-system failure.
        age::DecryptError::Io(error) if error.kind() == ErrorKind::UnexpectedEof => CRYPTO,
        age::DecryptError::Io(error) => io(&error),
        _ => CRYPTO,
    }
}

fn decrypt_inner(
    decryptor: Decryptor<File>,
    target: &mut OutputFile,
    seed: &SecretBytes,
) -> Outcome {
    let Some(identity) = crate::age_key::identity(seed) else {
        return CRYPTO;
    };
    let reader = match decryptor.decrypt(std::iter::once(&identity as &dyn age::Identity)) {
        Ok(reader) => reader,
        Err(error) => return age_error(error),
    };
    // InvalidData (authentication) and UnexpectedEof (missing chunk) only come from the age
    // stream and mean a damaged file; write failures are I/O (e.g. WriteZero).
    match copy_bounded(reader, &mut *target).and_then(|()| target.sync_all()) {
        Ok(()) => OK,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::InvalidData | ErrorKind::UnexpectedEof
            ) =>
        {
            CRYPTO
        }
        Err(error) => io(&error),
    }
}

/// Decrypts through authenticated EOF before publishing atomically.
///
/// # Errors
/// Source/target errors, invalid key or failed authentication.
pub fn age_decrypt_file(source: &Path, target: &Path, key: &UnlockedKey) -> Result<()> {
    if key.algorithm != crate::AGE_HYBRID {
        return Err(Error::InvalidInput { field: "key" });
    }
    let (source, _) = regular_file(source)?;
    // The header is public and parsed before the locked scope, whose arena only reclaims at
    // the end (repeated parsing with many recipients).
    let decryptor = match Decryptor::new(source) {
        Ok(decryptor) => decryptor,
        Err(error) => return outcome(age_error(error), Error::Decrypt),
    };
    let (output, mut target_file) = TempOutput::secret_file(target)?;
    protected(
        (key.secret(), Public((decryptor, &mut target_file))),
        |(seed, Public((decryptor, target)))| decrypt_inner(decryptor, target, seed),
        Error::Decrypt,
    )?;
    output.publish()
}

/// Reads an existing plaintext age identity once into locked memory and returns the seed for
/// a PQKeep key container (migration; delete the file afterwards).
///
/// # Errors
/// Source, permissions, size or invalid identity.
pub fn age_import_identity(identity_file: &Path) -> Result<SecretBytes> {
    let (mut file, size) = regular_file(identity_file)?;
    pqkeep_container::io::ensure_private(&file.metadata()?)?;
    let len = usize::try_from(size).map_err(|_| Error::InvalidInput {
        field: "identity_file",
    })?;
    if len == 0 || len > 4096 {
        return Err(Error::InvalidInput {
            field: "identity_file",
        });
    }
    let mut text = guarded::zeroed(len)?;
    file.read_exact(text.expose_mut())?;
    let mut seed = guarded::zeroed(crate::age_key::SEED_LEN)?;
    let parsed = crate::age_key::locked((&text, &mut seed), |(text, seed)| {
        let identity = std::str::from_utf8(text.expose())
            .ok()
            .and_then(single_identity_line)
            .and_then(|line| line.parse::<age::pq::Identity>().ok());
        let mut buf = [0u8; 32];
        if let Some(identity) = &identity {
            identity.write_seed(&mut buf);
        }
        seed.expose_mut().copy_from_slice(&buf);
        identity.is_some()
    })?;
    if parsed {
        Ok(seed)
    } else {
        Err(Error::InvalidInput {
            field: "identity_file",
        })
    }
}

fn single_identity_line(text: &str) -> Option<&str> {
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let line = lines.next()?;
    lines.next().is_none().then_some(line)
}
