//! Signatures of the primary key. rPGP signs with the deterministic variant of ML-DSA; RFC 9980
//! (5.1.2, 9.3) specifies the hedged one, which mixes fresh randomness into every signature.

use ed448_goldilocks::EdwardsScalarBytes;
use ml_dsa::signature::Signer as _;
use ml_dsa::{MlDsa65, MlDsa87, MlDsaParams};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::errors::Result;
use pgp::packet::SecretKey;
use pgp::types::{
    Fingerprint, KeyDetails, KeyId, KeyVersion, Password, PlainSecretParams, PublicParams,
    SecretParams, SignatureBytes, SigningKey, Timestamp,
};
use rand::rngs::SysRng;

/// ML-DSA-65+Ed25519 or ML-DSA-87+Ed448 key that signs hedged. Only used inside `guarded::run`.
#[derive(Debug)]
pub(super) struct HedgedSigner<'a>(pub(super) &'a SecretKey);

impl SigningKey for HedgedSigner<'_> {
    fn sign(&self, _: &Password, hash: HashAlgorithm, digest: &[u8]) -> Result<SignatureBytes> {
        // `hash_alg` is SHA3-256 for ML-DSA-65+Ed25519 and SHA3-512 for ML-DSA-87+Ed448: RFC 9580
        // (5.2.3.5) requires at least 512 bits with Ed448, stricter than RFC 9980 for the composite.
        if hash != HashAlgorithm::Sha3_512 && hash != self.hash_alg() {
            return Err(String::from("hash algorithm not allowed for signatures").into());
        }
        let SecretParams::Plain(params) = self.0.secret_params() else {
            return Err(String::from("locked key").into());
        };
        let (mut bytes, ml_dsa) = match params {
            PlainSecretParams::MlDsa65Ed25519(key) => {
                let (ed25519, seed) = key.as_bytes();
                let ed25519 = ed25519_dalek::SigningKey::from_bytes(ed25519);
                let ml_dsa = hedged_ml_dsa::<MlDsa65>(seed, digest)?;
                (ed25519.sign(digest).to_vec(), ml_dsa)
            }
            PlainSecretParams::MlDsa87Ed448(key) => {
                let (ed448, seed) = key.as_bytes();
                let ed448 = ed448_goldilocks::SigningKey::from(EdwardsScalarBytes::from(*ed448));
                let ml_dsa = hedged_ml_dsa::<MlDsa87>(seed, digest)?;
                (ed448.sign(digest).to_bytes().to_vec(), ml_dsa)
            }
            _ => return Err(String::from("not an ML-DSA key").into()),
        };
        bytes.extend_from_slice(&ml_dsa);
        Ok(SignatureBytes::Native(bytes.into()))
    }

    fn hash_alg(&self) -> HashAlgorithm {
        SigningKey::hash_alg(self.0)
    }
}

/// Hedged ML-DSA signature with an empty context (RFC 9980, 5.1.2).
fn hedged_ml_dsa<P: MlDsaParams>(seed: &[u8; 32], digest: &[u8]) -> Result<Vec<u8>> {
    let key = ml_dsa::SigningKey::<P>::from_seed(seed.into());
    let signature = key
        .expanded_key()
        .sign_randomized(digest, &[], &mut SysRng)
        .map_err(|_| String::from("ML-DSA signature failed"))?;
    Ok(signature.encode().to_vec())
}

impl KeyDetails for HedgedSigner<'_> {
    fn version(&self) -> KeyVersion {
        self.0.version()
    }
    fn legacy_key_id(&self) -> KeyId {
        self.0.legacy_key_id()
    }
    fn fingerprint(&self) -> Fingerprint {
        self.0.fingerprint()
    }
    fn algorithm(&self) -> PublicKeyAlgorithm {
        self.0.algorithm()
    }
    fn created_at(&self) -> Timestamp {
        self.0.created_at()
    }
    fn legacy_v3_expiration_days(&self) -> Option<u16> {
        self.0.legacy_v3_expiration_days()
    }
    fn public_params(&self) -> &PublicParams {
        self.0.public_params()
    }
}

#[cfg(test)]
#[path = "pgp_signer_tests.rs"]
mod tests;
