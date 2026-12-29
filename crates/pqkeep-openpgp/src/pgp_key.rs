//! RFC 9980 `OpenPGP` key in the PQKeep container (#479). Only the raw material is stored
//! (160 or 209 bytes, encrypted like every key); the signed v6 certificate is rebuilt on demand from
//! material, creation time and user ID.

use std::num::NonZero;

use pgp::composed::SignedSecretKey;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::crypto::{ml_dsa65_ed25519, ml_dsa87_ed448, ml_kem768_x25519, ml_kem1024_x448};
use pgp::packet::{self, PubKeyInner, UserId};
use pgp::ser::Serialize;
use pgp::types::{
    KeyVersion, PacketHeaderVersion, PlainSecretParams, PublicParams, SecretParams, Timestamp,
};
use rand::rngs::SysRng;
use secretrun::Public;

use pqkeep_container::crypto::{KeyAlgorithm, SecretBytes, guarded, rng};
use pqkeep_container::{Error, Result};

use crate::pgp_selfsign;

/// Ed25519 | ML-DSA-65-Seed | X25519 | ML-KEM-768-Seed.
pub const SECRET_LEN: usize = 32 + 32 + 32 + 64;
/// Public parameters of both keys.
pub const PUBLIC_LEN: usize = (32 + 1952) + (32 + 1184);
/// Ed448 | ML-DSA-87-Seed | X448 | ML-KEM-1024-Seed.
pub const SECRET_LEN_LEVEL5: usize = 57 + 32 + 56 + 64;
/// Public parameters of both level 5 keys.
pub const PUBLIC_LEN_LEVEL5: usize = (57 + 2592) + (56 + 1568);

/// RFC 9980 `OpenPGP` key (ML-DSA-65+Ed25519, ML-KEM-768+X25519), only for `pqkeep pgp` (#479).
pub const PGP_HYBRID: KeyAlgorithm = KeyAlgorithm::new(
    "PGP-MLDSA65ED25519-MLKEM768X25519",
    SECRET_LEN,
    PUBLIC_LEN,
    public_from_secret,
);

/// The same with NIST level 5 (ML-DSA-87+Ed448, ML-KEM-1024+X448), only as an explicit choice (#501).
pub const PGP_HYBRID_LEVEL5: KeyAlgorithm = KeyAlgorithm::new(
    "PGP-MLDSA87ED448-MLKEM1024X448",
    SECRET_LEN_LEVEL5,
    PUBLIC_LEN_LEVEL5,
    public_from_secret_level5,
);

fn invalid(_: impl std::fmt::Debug) -> Error {
    Error::InvalidInput { field: "pgp_key" }
}

/// `N` bytes of `secret` from `from`.
fn part<const N: usize>(secret: &[u8], from: usize) -> Result<[u8; N]> {
    let part = secret
        .get(from..from + N)
        .ok_or_else(|| invalid("length"))?;
    part.try_into().map_err(invalid)
}

/// Secret and public parameters. The length of the material tells the two kinds apart.
fn params(secret: &[u8]) -> Result<[(PlainSecretParams, PublicParams); 2]> {
    match secret.len() {
        SECRET_LEN => {
            let sign =
                ml_dsa65_ed25519::SecretKey::try_from_bytes(part(secret, 0)?, part(secret, 32)?)
                    .map_err(invalid)?;
            let encrypt =
                ml_kem768_x25519::SecretKey::try_from_bytes(part(secret, 64)?, part(secret, 96)?)
                    .map_err(invalid)?;
            let sign_public = PublicParams::MlDsa65Ed25519((&sign).into());
            let encrypt_public = PublicParams::MlKem768X25519((&encrypt).into());
            Ok([
                (PlainSecretParams::MlDsa65Ed25519(sign), sign_public),
                (PlainSecretParams::MlKem768X25519(encrypt), encrypt_public),
            ])
        }
        SECRET_LEN_LEVEL5 => {
            let sign =
                ml_dsa87_ed448::SecretKey::try_from_bytes(part(secret, 0)?, part(secret, 57)?)
                    .map_err(invalid)?;
            let encrypt =
                ml_kem1024_x448::SecretKey::try_from_bytes(part(secret, 89)?, part(secret, 145)?)
                    .map_err(invalid)?;
            let sign_public = PublicParams::MlDsa87Ed448((&sign).into());
            let encrypt_public = PublicParams::MlKem1024X448((&encrypt).into());
            Ok([
                (PlainSecretParams::MlDsa87Ed448(sign), sign_public),
                (PlainSecretParams::MlKem1024X448(encrypt), encrypt_public),
            ])
        }
        _ => Err(invalid("length")),
    }
}

/// Algorithms of the primary key and the subkey.
fn algorithms(sign: &PublicParams) -> Result<(PublicKeyAlgorithm, PublicKeyAlgorithm)> {
    match sign {
        PublicParams::MlDsa65Ed25519(_) => Ok((
            PublicKeyAlgorithm::MlDsa65Ed25519,
            PublicKeyAlgorithm::MlKem768X25519,
        )),
        PublicParams::MlDsa87Ed448(_) => Ok((
            PublicKeyAlgorithm::MlDsa87Ed448,
            PublicKeyAlgorithm::MlKem1024X448,
        )),
        _ => Err(invalid("algorithm")),
    }
}

/// Public part for the material of [`PGP_HYBRID`].
///
/// # Errors
/// Wrong length or invalid material.
pub fn public_from_secret(secret: &SecretBytes) -> Result<Vec<u8>> {
    public_part::<SECRET_LEN, PUBLIC_LEN>(secret)
}

fn public_from_secret_level5(secret: &SecretBytes) -> Result<Vec<u8>> {
    public_part::<SECRET_LEN_LEVEL5, PUBLIC_LEN_LEVEL5>(secret)
}

fn public_part<const SECRET: usize, const PUBLIC: usize>(secret: &SecretBytes) -> Result<Vec<u8>> {
    if secret.len() != SECRET {
        return Err(invalid("length"));
    }
    // Derivation only on the locked stack/heap (seed copies are made there).
    let (ok, Public(public)) = guarded::run(guarded::FORMAT, secret, |secret| {
        let mut out = [0u8; PUBLIC];
        let ok = derive_public(secret.expose(), &mut out).is_ok();
        (ok, Public(out))
    })?;
    if ok {
        Ok(public.to_vec())
    } else {
        Err(invalid("material"))
    }
}

fn derive_public(secret: &[u8], out: &mut [u8]) -> Result<()> {
    let [(_, sign), (_, encrypt)] = params(secret)?;
    let mut bytes = sign.to_bytes().map_err(invalid)?;
    bytes.extend(encrypt.to_bytes().map_err(invalid)?);
    if bytes.len() != out.len() {
        return Err(invalid("public length"));
    }
    out.copy_from_slice(&bytes);
    Ok(())
}

/// v6 fingerprint (hex) from the public part and creation time – without unlocking.
///
/// # Errors
/// Invalid public part.
pub fn fingerprint(public: &[u8], created: u32) -> Result<String> {
    let (algorithm, sign) = match public.len() {
        PUBLIC_LEN => (PublicKeyAlgorithm::MlDsa65Ed25519, &public[..32 + 1952]),
        PUBLIC_LEN_LEVEL5 => (PublicKeyAlgorithm::MlDsa87Ed448, &public[..57 + 2592]),
        _ => return Err(invalid("public length")),
    };
    let params =
        PublicParams::try_from_reader(algorithm, Some(sign.len()), sign).map_err(invalid)?;
    let inner = PubKeyInner::new(
        KeyVersion::V6,
        algorithm,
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

/// Fresh material (locked) and public part of [`PGP_HYBRID`].
///
/// # Errors
/// RNG or invalid material.
pub fn generate() -> Result<(SecretBytes, Vec<u8>)> {
    let secret = rng::secret(SECRET_LEN)?;
    let public = public_from_secret(&secret)?;
    Ok((secret, public))
}

/// Signed v6 key with subkey and user ID, ending `lifetime` seconds after `created`.
pub(crate) fn signed_key(
    secret: &[u8],
    created: u32,
    user_id: &str,
    lifetime: Option<NonZero<u32>>,
) -> Result<SignedSecretKey> {
    let [(sign_secret, sign_public), (encrypt_secret, encrypt_public)] = params(secret)?;
    let (sign, encrypt) = algorithms(&sign_public)?;
    let created = Timestamp::from_secs(created);
    let mut rng = rand::rand_core::UnwrapErr(SysRng);
    let primary_public = packet::PublicKey::from_inner(
        PubKeyInner::new(KeyVersion::V6, sign, created, None, sign_public).map_err(invalid)?,
    )
    .map_err(invalid)?;
    let primary = packet::SecretKey::new(primary_public, SecretParams::Plain(sign_secret))
        .map_err(invalid)?;
    let sub_public = packet::PublicSubkey::from_inner(
        PubKeyInner::new(KeyVersion::V6, encrypt, created, None, encrypt_public)
            .map_err(invalid)?,
    )
    .map_err(invalid)?;
    let sub = packet::SecretSubkey::new(sub_public, SecretParams::Plain(encrypt_secret))
        .map_err(invalid)?;
    let id = UserId::from_str(PacketHeaderVersion::default(), user_id).map_err(invalid)?;
    pgp_selfsign::signed(&mut rng, primary, sub, id, lifetime).map_err(invalid)
}
