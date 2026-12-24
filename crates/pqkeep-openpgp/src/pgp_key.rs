//! DE: `OpenPGP`-Schlüssel nach RFC 9980 im PQKeep-Container (#479). Gespeichert wird nur das
//!     Rohmaterial (160 Byte, verschlüsselt wie jeder Schlüssel): Ed25519- und ML-DSA-65-Seed des
//!     Signaturschlüssels, X25519 und ML-KEM-768-Seed des Verschlüsselungs-Unterschlüssels. Das
//!     signierte v6-Zertifikat wird bei Bedarf aus Material, Erstellzeit und User-ID neu gebaut.
//! EN: RFC 9980 `OpenPGP` key in the PQKeep container (#479). Only the raw material is stored
//!     (160 bytes, encrypted like every key); the signed v6 certificate is rebuilt on demand from
//!     material, creation time and user ID.

use pgp::composed::{KeyDetails, SignedSecretKey, SignedSecretSubKey};
use pgp::crypto::aead::AeadAlgorithm;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::crypto::{ml_dsa65_ed25519, ml_kem768_x25519};
use pgp::packet::{self, Features, KeyFlags, PubKeyInner, UserId};
use pgp::ser::Serialize;
use pgp::types::{
    CompressionAlgorithm, KeyVersion, PacketHeaderVersion, Password, PlainSecretParams,
    PublicParams, SecretParams, Timestamp,
};
use rand::{CryptoRng, rngs::SysRng};

use pqkeep_container::crypto::{KeyAlgorithm, SecretBytes, guarded, rng};
use pqkeep_container::{Error, Result};

/// DE/EN: Ed25519 | ML-DSA-65-Seed | X25519 | ML-KEM-768-Seed.
pub const SECRET_LEN: usize = 32 + 32 + 32 + 64;
/// DE/EN: Öffentliche Parameter beider Schlüssel / public parameters of both keys.
pub const PUBLIC_LEN: usize = (32 + 1952) + (32 + 1184);

/// RFC 9980 `OpenPGP` key (ML-DSA-65+Ed25519, ML-KEM-768+X25519), only for `pqkeep pgp` (#479).
pub const PGP_HYBRID: KeyAlgorithm = KeyAlgorithm::new(
    "PGP-MLDSA65ED25519-MLKEM768X25519",
    SECRET_LEN,
    PUBLIC_LEN,
    public_from_secret,
);

fn invalid(_: impl std::fmt::Debug) -> Error {
    Error::InvalidInput { field: "pgp_key" }
}

/// DE/EN: Ed25519, ML-DSA-65-Seed, X25519, ML-KEM-768-Seed.
type Parts = ([u8; 32], [u8; 32], [u8; 32], [u8; 64]);

fn split(secret: &[u8]) -> Result<Parts> {
    if secret.len() != SECRET_LEN {
        return Err(invalid("length"));
    }
    let part = |from: usize, len: usize| secret[from..from + len].to_vec();
    Ok((
        part(0, 32).try_into().map_err(invalid)?,
        part(32, 32).try_into().map_err(invalid)?,
        part(64, 32).try_into().map_err(invalid)?,
        part(96, 64).try_into().map_err(invalid)?,
    ))
}

/// DE: Geheime und öffentliche Parameter beider Schlüssel. EN: Secret and public parameters.
fn params(secret: &[u8]) -> Result<[(PlainSecretParams, PublicParams); 2]> {
    let (ed, dsa, x, kem) = split(secret)?;
    let sign = ml_dsa65_ed25519::SecretKey::try_from_bytes(ed, dsa).map_err(invalid)?;
    let encrypt = ml_kem768_x25519::SecretKey::try_from_bytes(x, kem).map_err(invalid)?;
    let sign_public = PublicParams::MlDsa65Ed25519((&sign).into());
    let encrypt_public = PublicParams::MlKem768X25519((&encrypt).into());
    Ok([
        (PlainSecretParams::MlDsa65Ed25519(sign), sign_public),
        (PlainSecretParams::MlKem768X25519(encrypt), encrypt_public),
    ])
}

/// DE: Öffentlicher Teil (beide Parameter) zum Material. EN: Public part for the material.
///
/// # Errors
/// DE/EN: Falsche Länge oder ungültiges Material / wrong length or invalid material.
pub fn public_from_secret(secret: &[u8]) -> Result<Vec<u8>> {
    if secret.len() != SECRET_LEN {
        return Err(invalid("length"));
    }
    // DE: Ableitung nur auf gesperrtem Stack/Heap (Kopien der Seeds entstehen dort).
    // EN: Derivation only on the locked stack/heap (seed copies are made there).
    let (ok, public) = guarded::run(guarded::FORMAT, || {
        let mut out = [0u8; PUBLIC_LEN];
        let ok = derive_public(secret, &mut out).is_ok();
        (ok, out)
    })?;
    if ok {
        Ok(public.to_vec())
    } else {
        Err(invalid("material"))
    }
}

fn derive_public(secret: &[u8], out: &mut [u8; PUBLIC_LEN]) -> Result<()> {
    let [(_, sign), (_, encrypt)] = params(secret)?;
    let mut bytes = sign.to_bytes().map_err(invalid)?;
    bytes.extend(encrypt.to_bytes().map_err(invalid)?);
    if bytes.len() != PUBLIC_LEN {
        return Err(invalid("public length"));
    }
    out.copy_from_slice(&bytes);
    Ok(())
}

/// DE: v6-Fingerabdruck (Hex) aus öffentlichem Teil und Erstellzeit – ohne Entsperren.
/// EN: v6 fingerprint (hex) from the public part and creation time – without unlocking.
///
/// # Errors
/// DE/EN: Ungültiger öffentlicher Teil / invalid public part.
pub fn fingerprint(public: &[u8], created: u32) -> Result<String> {
    if public.len() != PUBLIC_LEN {
        return Err(invalid("public length"));
    }
    let sign = &public[..32 + 1952];
    let params =
        PublicParams::try_from_reader(PublicKeyAlgorithm::MlDsa65Ed25519, Some(sign.len()), sign)
            .map_err(invalid)?;
    let inner = PubKeyInner::new(
        KeyVersion::V6,
        PublicKeyAlgorithm::MlDsa65Ed25519,
        Timestamp::from_secs(created),
        None,
        params,
    )
    .map_err(invalid)?;
    let key = packet::PublicKey::from_inner(inner).map_err(invalid)?;
    Ok(super::hex(
        pgp::types::KeyDetails::fingerprint(&key).as_bytes(),
    ))
}

/// DE: Neues Material (gesperrt) samt öffentlichem Teil. EN: Fresh material (locked) and public part.
///
/// # Errors
/// DE/EN: Zufallsquelle oder ungültiges Material / RNG or invalid material.
pub fn generate() -> Result<(SecretBytes, Vec<u8>)> {
    let secret = rng::secret(SECRET_LEN)?;
    let public = public_from_secret(secret.expose())?;
    Ok((secret, public))
}

/// DE: Signiertes v6-Schlüsselpaket mit Unterschlüssel und User-ID.
/// EN: Signed v6 key with subkey and user ID.
pub(crate) fn signed_key(secret: &[u8], created: u32, user_id: &str) -> Result<SignedSecretKey> {
    let [(sign_secret, sign_public), (encrypt_secret, encrypt_public)] = params(secret)?;
    let created = Timestamp::from_secs(created);
    let mut rng = rand::rand_core::UnwrapErr(SysRng);
    let primary_public = packet::PublicKey::from_inner(
        PubKeyInner::new(
            KeyVersion::V6,
            PublicKeyAlgorithm::MlDsa65Ed25519,
            created,
            None,
            sign_public,
        )
        .map_err(invalid)?,
    )
    .map_err(invalid)?;
    let primary = packet::SecretKey::new(primary_public, SecretParams::Plain(sign_secret))
        .map_err(invalid)?;
    let sub_public = packet::PublicSubkey::from_inner(
        PubKeyInner::new(
            KeyVersion::V6,
            PublicKeyAlgorithm::MlKem768X25519,
            created,
            None,
            encrypt_public,
        )
        .map_err(invalid)?,
    )
    .map_err(invalid)?;
    let sub = packet::SecretSubkey::new(sub_public, SecretParams::Plain(encrypt_secret))
        .map_err(invalid)?;
    signed(&mut rng, primary, sub, user_id)
}

fn signed(
    rng: &mut (impl CryptoRng + ?Sized),
    primary: packet::SecretKey,
    sub: packet::SecretSubkey,
    user_id: &str,
) -> Result<SignedSecretKey> {
    let pw = Password::empty();
    let mut flags = KeyFlags::default();
    flags.set_certify(true);
    flags.set_sign(true);
    let mut features = Features::default();
    features.set_seipd_v2(true);
    let id = UserId::from_str(PacketHeaderVersion::default(), user_id).map_err(invalid)?;
    // DE/EN: Vorlieben = Zulassungsliste der Vorprüfung / preferences = pre-filter allow-list.
    let details = KeyDetails::new(
        Some(id),
        vec![],
        vec![],
        flags,
        features,
        [SymmetricKeyAlgorithm::AES256].into_iter().collect(),
        [
            HashAlgorithm::Sha3_512,
            HashAlgorithm::Sha3_256,
            HashAlgorithm::Sha512,
            HashAlgorithm::Sha256,
        ]
        .into_iter()
        .collect(),
        [CompressionAlgorithm::Uncompressed].into_iter().collect(),
        [(SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Ocb)]
            .into_iter()
            .collect(),
    )
    .sign(rng, &primary, primary.public_key(), &pw)
    .map_err(invalid)?;
    let mut sub_flags = KeyFlags::default();
    sub_flags.set_encrypt_comms(true);
    sub_flags.set_encrypt_storage(true);
    let binding = sub
        .sign(rng, &primary, primary.public_key(), &pw, sub_flags, None)
        .map_err(invalid)?;
    let sub = SignedSecretSubKey::new(sub, vec![binding]);
    Ok(SignedSecretKey::new(primary, details, vec![], vec![sub]))
}
