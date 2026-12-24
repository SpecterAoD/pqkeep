//! DE: `OpenPGP`-Dateien nach RFC 9980 (#479): Export, Ver-/Entschlüsseln, Signieren. Geheime
//!     Arbeit läuft auf gesperrtem Stack/Heap; Ausgaben erst nach Abschluss, ohne Überschreiben.
//!     Fremde Daten gehen erst nach der Vorprüfung an rPGP.
//! EN: RFC 9980 `OpenPGP` files (#479): export, encrypt/decrypt, sign. Secret work runs on a locked
//!     stack/heap; outputs only after completion, never overwriting. Foreign data reaches rPGP only
//!     after the pre-filter.

use std::fs::File;
use std::io::{BufReader, ErrorKind, Read, Seek, Write};
use std::path::Path;

use pgp::composed::{ArmorOptions, Message, MessageBuilder, SignedPublicSubKey};
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::Password;

use super::pgp_cert::{encryption_subkey, load_certificate, refused, sign_into};
use super::pgp_filter;
use crate::crypto::KeyAlgorithm;
use crate::crypto::guarded::{CRYPTO, OK, Outcome, io, protected};
use crate::envelope::UnlockedKey;
use crate::fsutil::OutputFile;
use crate::io::output::TempOutput;
use crate::io::source_open::{regular_file, stamped_file};
use crate::{Error, Result};

/// DE/EN: Vorprüfung liest höchstens so viel vom Dateianfang / pre-filter reads at most this prefix.
const PREFIX: usize = 1024 * 1024;

fn pgp_key(key: &UnlockedKey) -> Result<&[u8]> {
    if key.algorithm == KeyAlgorithm::PgpHybrid {
        Ok(key.secret().expose())
    } else {
        Err(Error::InvalidInput { field: "key" })
    }
}

/// DE: Sekunden seit 1970 aus `created_utc` (`YYYY-MM-DDThh:mm:ssZ`).
/// EN: Seconds since 1970 from `created_utc` (`YYYY-MM-DDThh:mm:ssZ`).
///
/// # Errors
/// DE/EN: Ungültige Zeit / invalid time.
pub fn created_secs(created_utc: &str) -> Result<u32> {
    let secs = crate::envelope::time::parse_rfc3339(created_utc)?;
    u32::try_from(secs).map_err(|_| Error::InvalidInput {
        field: "created_utc",
    })
}

/// DE: Öffentliches Zertifikat (ASCII-Armor) aus dem Container exportieren.
/// EN: Export the public certificate (ASCII armor) from the container.
///
/// # Errors
/// DE/EN: Falscher Schlüsseltyp, Ziel existiert, Speichersperre.
pub fn pgp_export(key: &UnlockedKey, created: u32, user_id: &str, target: &Path) -> Result<()> {
    let secret = pgp_key(key)?;
    let (output, mut file) = TempOutput::file(target)?;
    protected(
        || {
            let Ok(signed) = crate::crypto::pgp_key::signed_key(secret, created, user_id) else {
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

/// DE: Verschlüsselt eine reguläre Datei für 1–64 RFC-9980-Zertifikate (binär, SEIPD v2).
/// EN: Encrypts a regular file for 1–64 RFC 9980 certificates (binary, SEIPD v2).
///
/// # Errors
/// DE/EN: Zertifikat nicht zugelassen/ungültig, Quell-/Zielfehler, Speichersperre.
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
    // DE/EN: Jeder Empfänger braucht vorab einen nutzbaren Unterschlüssel / every recipient needs a usable subkey.
    let recipients = certificates
        .iter()
        .map(encryption_subkey)
        .collect::<Result<Vec<_>>>()?;
    let (source, stamp) = stamped_file(source)?;
    let (output, mut file) = TempOutput::file(target)?;
    protected(
        || encrypt_inner(&source, &mut file, &recipients),
        Error::Crypto,
    )?;
    stamp.ensure_unchanged(&source)?;
    output.publish()
}

fn decrypt_inner(source: File, target: &mut OutputFile, secret: &[u8], created: u32) -> Outcome {
    let Ok(key) = crate::crypto::pgp_key::signed_key(secret, created, "pqkeep") else {
        return CRYPTO;
    };
    let Ok(message) = Message::from_bytes(BufReader::new(source)) else {
        return CRYPTO;
    };
    let Ok(mut message) = message.decrypt(&Password::empty(), &key) else {
        return CRYPTO;
    };
    // DE/EN: Keine Kompression (Entpackbomben) / no compression (decompression bombs).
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

/// DE: rPGP meldet Authentifizierungs- und Rahmenfehler als Lesefehler (`Other`/`InvalidInput`/`InvalidData`/
///     `UnexpectedEof`, z. B. OCB-Tag): beschädigte Datei. Andere Lesefehler (etwa voller Bereich): E/A.
/// EN: rPGP reports authentication and framing failures as read errors: damaged file. Others: I/O.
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

/// DE: Entschlüsselt nach Vorprüfung; veröffentlicht erst nach authentifiziertem Ende.
/// EN: Decrypts after the pre-filter; publishes only after the authenticated end.
///
/// # Errors
/// DE/EN: Nicht zugelassen, falscher Schlüssel/Manipulation ([`Error::Decrypt`]), E/A-Fehler.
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
    // DE: Dasselbe Handle, kein zweites Öffnen per Namen (sonst erreicht ungeprüfte Ersatzdatei rPGP).
    // EN: Same handle, no second open by name (otherwise an unchecked replacement would reach rPGP).
    file.rewind()?;
    let (output, mut target_file) = TempOutput::secret_file(target)?;
    protected(
        || decrypt_inner(file, &mut target_file, secret, created),
        Error::Decrypt,
    )?;
    output.publish()
}

/// DE: Abgetrennte Signatur (ASCII-Armor) über eine Datei. EN: Detached signature over a file.
///
/// # Errors
/// DE/EN: Falscher Schlüsseltyp, Quell-/Zielfehler, Speichersperre.
pub fn pgp_sign_file(source: &Path, target: &Path, key: &UnlockedKey, created: u32) -> Result<()> {
    let secret = pgp_key(key)?;
    let (source, stamp) = stamped_file(source)?;
    let (output, mut file) = TempOutput::file(target)?;
    protected(
        || {
            let Ok(signed) = crate::crypto::pgp_key::signed_key(secret, created, "pqkeep") else {
                return CRYPTO;
            };
            match sign_into(&signed, BufReader::new(&source), &mut file)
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
