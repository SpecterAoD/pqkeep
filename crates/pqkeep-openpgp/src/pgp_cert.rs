//! DE: `OpenPGP`-Zertifikate und Signaturen (#479): Armor lesen, Zertifikat erst nach der
//!     Vorprüfung an rPGP geben, Empfänger-Unterschlüssel wählen, Signieren.
//! EN: `OpenPGP` certificates and signatures (#479): read armor, hand certificates to rPGP only after
//!     the pre-filter, choose the recipient subkey, sign.

use std::io::{Read, Write};
use std::path::Path;

use base64ct::{Base64, Encoding};
use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey, SignedPublicSubKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::types::{KeyDetails, Password, Timestamp};

use super::pgp_filter::{self, ENCRYPTION, Kind, Refusal};
use super::pgp_validity::{self as validity, Problem};
use pqkeep_container::{Error, Result};

/// DE/EN: Höchstgröße eines Zertifikats bzw. einer Signatur / maximum certificate or signature size.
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

/// DE: Binär oder ASCII-Armor; Armor wird streng dekodiert (Prüfsummenzeile optional).
/// EN: Binary or ASCII armor; armor is decoded strictly (checksum line optional).
///
/// # Errors
/// DE/EN: Kein gültiges Armor / no valid armor.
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

/// DE: Zertifikat laden: Vorprüfung, rPGP, Selbstsignaturen prüfen.
/// EN: Load a certificate: pre-filter, rPGP, verify self-signatures.
///
/// # Errors
/// DE/EN: Nicht zugelassenes Verfahren, kaputtes oder ungültig signiertes Zertifikat.
pub fn load_certificate(path: &Path) -> Result<SignedPublicKey> {
    let data = small_file(path)?;
    pgp_filter::check(&data, Kind::Certificate).map_err(refused)?;
    let key = SignedPublicKey::from_bytes(&data[..]).map_err(rpgp)?;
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

/// DE: Erster jetzt gültiger Verschlüsselungs-Unterschlüssel nach RFC 9980; auch der Primärschlüssel muss gelten.
/// EN: First RFC 9980 encryption subkey valid now; the primary key must be valid too.
///
/// # Errors
/// DE/EN: Abgelaufen, widerrufen oder noch nicht gültig (`certificate_*`); ohne passenden Unterschlüssel
/// [`Error::Unsupported`] / expired, revoked or not valid yet; no suitable subkey.
pub fn encryption_subkey(key: &SignedPublicKey) -> Result<&SignedPublicSubKey> {
    let now = Timestamp::now().as_secs().into();
    let primary = validity::primary(key, now).ok_or(Error::Unsupported)?;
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
            // DE/EN: Den ersten Grund melden / report the first reason.
            Err(problem) if failure == Error::Unsupported => failure = unusable(problem),
            Err(_) => {}
        }
    }
    Err(failure)
}

/// DE: Abgetrennte Signatur (SHA3-512) über eine Quelle, ASCII-Armor.
/// EN: Detached signature (SHA3-512) over a source, ASCII armor.
pub(super) fn sign_into(
    key: &pgp::composed::SignedSecretKey,
    source: impl Read,
    mut out: impl Write,
) -> std::io::Result<()> {
    let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
    let signature = DetachedSignature::sign_binary_data(
        &mut rng,
        &key.primary_key,
        &Password::empty(),
        HashAlgorithm::Sha3_512,
        source,
    )
    .map_err(std::io::Error::other)?;
    let armored = signature
        .to_armored_string(pgp::composed::ArmorOptions::default())
        .map_err(std::io::Error::other)?;
    out.write_all(armored.as_bytes())
}

/// DE/EN: Kleinbuchstaben-Hex / lowercase hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}
