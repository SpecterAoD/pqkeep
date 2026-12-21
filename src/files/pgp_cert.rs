//! DE: `OpenPGP`-Zertifikate und Signaturen (#479): Armor lesen, Zertifikat erst nach der
//!     Vorprüfung an rPGP geben, Export aus dem PQKeep-Container, Signieren und Prüfen.
//! EN: `OpenPGP` certificates and signatures (#479): read armor, hand certificates to rPGP only after
//!     the pre-filter, export from the PQKeep container, sign and verify.

use std::io::{Read, Write};
use std::path::Path;

use base64ct::{Base64, Encoding};
use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey, SignedPublicSubKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{KeyFlags, Signature, SignatureType};
use pgp::types::{KeyDetails, Password};

use super::pgp_filter::{self, ENCRYPTION, Kind, Refusal, SIGNING};
use crate::{Error, Result};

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
    let (mut file, size) = super::age_io::regular_file(path)?;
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

/// DE: Verschlüsselungs-Unterschlüssel nach RFC 9980 mit Verschlüsselungs-Flag und ohne Widerruf.
/// EN: RFC 9980 encryption subkey with an encryption flag and no revocation.
///
/// # Errors
/// DE/EN: Kein passender Unterschlüssel / no suitable subkey.
pub fn encryption_subkey(key: &SignedPublicKey) -> Result<&SignedPublicSubKey> {
    key.public_subkeys
        .iter()
        .find(|sub| {
            ENCRYPTION.contains(&u8::from(sub.key.algorithm()))
                && usable(sub, |flags| {
                    flags.encrypt_comms() || flags.encrypt_storage()
                })
        })
        .ok_or(Error::Unsupported)
}

/// DE: Bindung mit dem gewünschten Flag (Rückbindung prüft `verify_bindings` beim Laden) und kein Widerruf.
/// EN: Binding with the wanted flag (back signature checked by `verify_bindings` on load) and no revocation.
fn usable(sub: &SignedPublicSubKey, wanted: impl Fn(&KeyFlags) -> bool) -> bool {
    let bound = sub
        .signatures
        .iter()
        .any(|b| b.typ() == Some(SignatureType::SubkeyBinding) && wanted(&b.key_flags()));
    let revoked = sub
        .signatures
        .iter()
        .any(|b| b.typ() == Some(SignatureType::SubkeyRevocation));
    bound && !revoked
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

/// DE: Prüft eine abgetrennte Signatur über `source` mit dem Zertifikat.
/// EN: Verifies a detached signature over `source` with the certificate.
///
/// # Errors
/// DE/EN: Nicht zugelassen, kaputt oder ungültig ([`Error::InvalidSignature`]).
pub fn verify_file(source: &Path, signature: &Path, certificate: &Path) -> Result<String> {
    let key = load_certificate(certificate)?;
    let data = small_file(signature)?;
    pgp_filter::check(&data, Kind::Signature).map_err(refused)?;
    let sig = DetachedSignature::from_bytes(&data[..]).map_err(rpgp)?;
    let (source, _) = super::age_io::regular_file(source)?;
    let source = std::io::BufReader::new(source);
    let names = |fingerprint: pgp::types::Fingerprint| {
        sig.signature
            .issuer_fingerprint()
            .iter()
            .any(|issuer| **issuer == fingerprint)
    };
    let verified = if names(key.primary_key.fingerprint()) && primary_can_sign(&key) {
        sig.signature.verify(&key.primary_key, source)
    } else if let Some(sub) = signing_subkey(&key, &sig.signature, names) {
        sig.signature.verify(&sub.key, source)
    } else {
        return Err(Error::InvalidSignature);
    };
    verified.map_err(|_| Error::InvalidSignature)?;
    Ok(hex(key.fingerprint().as_bytes()))
}

/// DE: Primärschlüssel mit Signier-Flag in einer Selbstsignatur (RFC 9580; geprüft von `verify_bindings`).
/// EN: Primary key with the sign flag in a self-signature (RFC 9580; checked by `verify_bindings`).
fn primary_can_sign(key: &SignedPublicKey) -> bool {
    let details = &key.details;
    details
        .direct_signatures
        .iter()
        .chain(details.users.iter().flat_map(|user| user.signatures.iter()))
        .any(|signature| signature.key_flags().sign())
}

/// DE: Signier-Unterschlüssel, den die Signatur als Aussteller nennt: RFC-9980-Verfahren, Bindung mit Signier-Flag
/// (Rückbindung prüft `verify_bindings` beim Laden), nicht widerrufen.
/// EN: Signing subkey named as issuer: RFC 9980 algorithm, binding with the sign flag (back signature checked by
/// `verify_bindings` on load), not revoked.
fn signing_subkey<'a>(
    key: &'a SignedPublicKey,
    signature: &Signature,
    names: impl Fn(pgp::types::Fingerprint) -> bool,
) -> Option<&'a SignedPublicSubKey> {
    key.public_subkeys.iter().find(|sub| {
        let algorithm = u8::from(sub.key.algorithm());
        SIGNING.contains(&algorithm)
            && signature.config().map(|c| u8::from(c.pub_alg)) == Some(algorithm)
            && names(sub.key.fingerprint())
            && usable(sub, KeyFlags::sign)
    })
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
