//! JSON output and strict validation of parsed JSON: magic, version, algorithm, KDF and cipher
//! identifiers, timestamp, metadata, lengths of all binary fields, key ID against public key, KDF
//! bounds.

use super::encoding::{b64_decode as decode_b64, b64_encode, hex_decode as decode_key_id};
use super::format::{
    CIPHER_ALGORITHM, CipherJson, FORMAT_VERSION, KDF_ALGORITHM, KDF_VERSION, KdfJson, KeyFileJson,
    MAGIC,
};
use super::keyfile::{KEY_ID_LEN, KeyFile, MAX_FILE_BYTES, fingerprint, salt_len_ok};
use super::{Metadata, time};
use crate::crypto::KeyAlgorithm;
use crate::crypto::aead::{NONCE_LEN, TAG_LEN};
use crate::crypto::kdf::{KdfParams, MAX_SALT_LEN};
use crate::crypto::protect::ProtectedKey;
use crate::{Error, Result};

fn field(field: &'static str) -> Error {
    Error::InvalidInput { field }
}

impl KeyFile {
    /// DE: JSON-Darstellung (eingerückt). EN: JSON representation (pretty-printed).
    ///
    /// # Errors
    /// DE/EN: [`Error::InvalidInput`] (praktisch nie / practically never).
    pub fn to_json(&self) -> Result<String> {
        let p = &self.protected;
        let json = KeyFileJson {
            magic: MAGIC.to_owned(),
            format_version: FORMAT_VERSION,
            algorithm: self.algorithm.id().to_owned(),
            key_id: self.key_id_hex(),
            created_utc: self.created_utc.clone(),
            metadata: (&self.metadata).into(),
            public_key: b64_encode(&self.public_key),
            kdf: KdfJson {
                algorithm: KDF_ALGORITHM.to_owned(),
                version: KDF_VERSION,
                memory_kib: p.kdf.memory_kib,
                iterations: p.kdf.iterations,
                parallelism: p.kdf.parallelism,
                salt: b64_encode(&p.salt),
            },
            cipher: CipherJson {
                algorithm: CIPHER_ALGORITHM.to_owned(),
                nonce: b64_encode(&p.nonce),
                ciphertext: b64_encode(&p.ciphertext),
            },
        };
        let mut text = serde_json::to_string_pretty(&json).map_err(|_| field("json"))?;
        text.push('\n');
        Ok(text)
    }

    /// DE: Liest und prüft JSON streng (Größe, Felder, Version, Längen, Grenzen).
    /// EN: Parses and validates JSON strictly (size, fields, version, lengths, bounds).
    ///
    /// # Errors
    /// DE/EN: [`Error::InvalidInput`] mit Feldnamen / with field name, [`Error::Unsupported`],
    /// [`Error::KdfParams`].
    pub fn from_json(text: &str, known: &[KeyAlgorithm]) -> Result<Self> {
        if text.len() > MAX_FILE_BYTES {
            return Err(field("file"));
        }
        let json: KeyFileJson = serde_json::from_str(text).map_err(|_| field("json"))?;
        from_parsed(json, known)
    }
}

/// DE: Wandelt geprüftes JSON in eine [`KeyFile`]. EN: Turns validated JSON into a [`KeyFile`].
fn from_parsed(json: KeyFileJson, known: &[KeyAlgorithm]) -> Result<KeyFile> {
    let algorithm = check_identifiers(&json, known)?;
    time::parse_rfc3339(&json.created_utc)?;
    let public_key = decode_b64(&json.public_key, algorithm.public_key_len(), "public_key")?;
    if public_key.len() != algorithm.public_key_len() {
        return Err(field("public_key"));
    }
    let key_id = decode_key_id(&json.key_id, KEY_ID_LEN, "key_id")?;
    if fingerprint(&public_key) != key_id {
        return Err(field("key_id"));
    }
    let protected = decode_protected(algorithm, &json)?;
    let metadata = Metadata::from(json.metadata);
    metadata.validate()?;
    Ok(KeyFile {
        algorithm,
        key_id,
        created_utc: json.created_utc,
        metadata,
        public_key,
        protected,
    })
}

/// Magic, version, algorithm, KDF and cipher identifiers.
fn check_identifiers(json: &KeyFileJson, known: &[KeyAlgorithm]) -> Result<KeyAlgorithm> {
    if json.magic != MAGIC {
        return Err(field("magic"));
    }
    if json.format_version != FORMAT_VERSION {
        return Err(Error::Unsupported);
    }
    let algorithm = KeyAlgorithm::from_id(&json.algorithm, known)?;
    let ids_ok = json.kdf.algorithm == KDF_ALGORITHM
        && json.kdf.version == KDF_VERSION
        && json.cipher.algorithm == CIPHER_ALGORITHM;
    if ids_ok {
        Ok(algorithm)
    } else {
        Err(Error::Unsupported)
    }
}

/// DE: KDF-Parameter (Grenzen), Salt, Nonce und Chiffrat mit exakten Längen.
/// EN: KDF parameters (bounds), salt, nonce and ciphertext with exact lengths.
fn decode_protected(algorithm: KeyAlgorithm, json: &KeyFileJson) -> Result<ProtectedKey> {
    let kdf = KdfParams {
        memory_kib: json.kdf.memory_kib,
        iterations: json.kdf.iterations,
        parallelism: json.kdf.parallelism,
    };
    kdf.validate()?;
    let salt = decode_b64(&json.kdf.salt, MAX_SALT_LEN, "salt")?;
    if !salt_len_ok(salt.len()) {
        return Err(field("salt"));
    }
    let nonce = decode_b64(&json.cipher.nonce, NONCE_LEN, "nonce")?;
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| field("nonce"))?;
    let ct_len = algorithm.secret_len() + TAG_LEN;
    let ciphertext = decode_b64(&json.cipher.ciphertext, ct_len, "ciphertext")?;
    if ciphertext.len() != ct_len {
        return Err(field("ciphertext"));
    }
    Ok(ProtectedKey {
        algorithm,
        kdf,
        salt,
        nonce,
        ciphertext,
    })
}
