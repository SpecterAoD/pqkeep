//! DE: Linux-first-Dateiadapter für das hybride age-Profil `mlkem768x25519`.
//! EN: Linux-first file adapter for the hybrid age profile `mlkem768x25519`.

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::path::Path;

use age::{Decryptor, Encryptor};

use pqkeep_container::crypto::SecretBytes;
use pqkeep_container::crypto::guarded::{CRYPTO, OK, Outcome, io, outcome, protected};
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
    // DE/EN: Ab hier sind alle Fehler Lese-/Schreibfehler / from here on all failures are I/O.
    let written = encryptor
        .wrap_output(WholeWrites(target))
        .and_then(|mut writer| {
            copy_bounded(source, &mut writer)?;
            writer.finish()?.0.sync_all()
        });
    written.map_or_else(|error| io(&error), |()| OK)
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
    let (source, stamp) = stamped_file(source)?;
    let (output, mut target_file) = TempOutput::file(target)?;
    protected(
        || encrypt_inner(&source, &mut target_file, &recipients),
        Error::Crypto,
    )?;
    stamp.ensure_unchanged(&source)?;
    output.publish()
}

fn age_error(error: age::DecryptError) -> Outcome {
    match error {
        // DE: Gekürzter Kopf/Nonce ist eine beschädigte Datei (Exit 3), kein Dateisystemfehler.
        // EN: A truncated header/nonce is a damaged file (exit 3), not a file-system failure.
        age::DecryptError::Io(error) if error.kind() == ErrorKind::UnexpectedEof => CRYPTO,
        age::DecryptError::Io(error) => io(&error),
        _ => CRYPTO,
    }
}

fn decrypt_inner(decryptor: Decryptor<File>, target: &mut OutputFile, seed: &[u8]) -> Outcome {
    let Some(identity) = crate::age_key::identity(seed) else {
        return CRYPTO;
    };
    let reader = match decryptor.decrypt(std::iter::once(&identity as &dyn age::Identity)) {
        Ok(reader) => reader,
        Err(error) => return age_error(error),
    };
    // DE: InvalidData (Authentifizierung) und UnexpectedEof (fehlender Chunk) kommen nur aus dem
    //     age-Strom und bedeuten eine beschädigte Datei; Schreibfehler sind E/A (z. B. WriteZero).
    // EN: InvalidData (authentication) and UnexpectedEof (missing chunk) only come from the age
    //     stream and mean a damaged file; write failures are I/O (e.g. WriteZero).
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

/// DE: Entschlüsselt erst vollständig authentifiziert und veröffentlicht dann atomar.
/// EN: Decrypts through authenticated EOF before publishing atomically.
///
/// # Errors
/// DE/EN: Quell-/Zielfehler, ungültiger Schlüssel oder fehlgeschlagene Authentifizierung.
pub fn age_decrypt_file(source: &Path, target: &Path, key: &UnlockedKey) -> Result<()> {
    if key.algorithm != crate::AGE_HYBRID {
        return Err(Error::InvalidInput { field: "key" });
    }
    let (source, _) = regular_file(source)?;
    // DE: Der Kopf ist öffentlich und wird vor dem gesperrten Bereich gelesen; dessen Arena gibt
    //     Freigaben erst am Ende zurück (wiederholtes Parsen bei vielen Empfängern).
    // EN: The header is public and parsed before the locked scope, whose arena only reclaims at
    //     the end (repeated parsing with many recipients).
    let decryptor = match Decryptor::new(source) {
        Ok(decryptor) => decryptor,
        Err(error) => return outcome(age_error(error), Error::Decrypt),
    };
    let (output, mut target_file) = TempOutput::secret_file(target)?;
    let seed = key.secret().expose();
    protected(
        || decrypt_inner(decryptor, &mut target_file, seed),
        Error::Decrypt,
    )?;
    output.publish()
}

/// DE: Liest eine vorhandene Klartext-age-Identität einmalig in gesperrten Speicher und gibt den
///     Seed für einen PQKeep-Schlüsselcontainer zurück (Umstieg; die Datei danach löschen).
/// EN: Reads an existing plaintext age identity once into locked memory and returns the seed for
///     a PQKeep key container (migration; delete the file afterwards).
///
/// # Errors
/// DE/EN: Quelle, Rechte, Größe oder ungültige Identität / source, permissions, size, invalid.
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
    let mut text = SecretBytes::zeroed(len)?;
    file.read_exact(text.expose_mut())?;
    let mut seed = SecretBytes::zeroed(crate::age_key::SEED_LEN)?;
    let line = std::str::from_utf8(text.expose())
        .ok()
        .and_then(single_identity_line)
        .ok_or(Error::InvalidInput {
            field: "identity_file",
        })?;
    let out = seed.expose_mut();
    let parsed = crate::age_key::locked(|| {
        let mut buf = [0u8; 32];
        let ok = line
            .parse::<age::pq::Identity>()
            .map(|id| id.write_seed(&mut buf))
            .is_ok();
        out.copy_from_slice(&buf);
        buf.fill(0);
        ok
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
