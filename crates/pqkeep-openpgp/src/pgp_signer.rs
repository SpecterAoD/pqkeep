//! Signatures of the primary key. rPGP signs with the deterministic variant of ML-DSA; RFC 9980
//! (5.1.2, 9.3) specifies the hedged one, which mixes fresh randomness into every signature.

use ml_dsa::MlDsa65;
use ml_dsa::signature::Signer as _;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::errors::Result;
use pgp::packet::SecretKey;
use pgp::types::{
    Fingerprint, KeyDetails, KeyId, KeyVersion, Password, PlainSecretParams, PublicParams,
    SecretParams, SignatureBytes, SigningKey, Timestamp,
};
use rand::rngs::SysRng;

/// ML-DSA-65+Ed25519 key that signs hedged. Only used inside `guarded::run`.
#[derive(Debug)]
pub(super) struct HedgedSigner<'a>(pub(super) &'a SecretKey);

impl SigningKey for HedgedSigner<'_> {
    fn sign(&self, _: &Password, hash: HashAlgorithm, digest: &[u8]) -> Result<SignatureBytes> {
        if hash != HashAlgorithm::Sha3_512 && hash != self.hash_alg() {
            return Err(String::from("hash algorithm not allowed for signatures").into());
        }
        let SecretParams::Plain(PlainSecretParams::MlDsa65Ed25519(key)) = self.0.secret_params()
        else {
            return Err(String::from("not an ML-DSA-65+Ed25519 key").into());
        };
        let (ed25519, seed) = key.as_bytes();
        let mut bytes = ed25519_dalek::SigningKey::from_bytes(ed25519)
            .sign(digest)
            .to_vec();
        let ml_dsa = ml_dsa::SigningKey::<MlDsa65>::from_seed(seed.into());
        let Ok(signature) = ml_dsa
            .expanded_key()
            .sign_randomized(digest, &[], &mut SysRng)
        else {
            return Err(String::from("ML-DSA signature failed").into());
        };
        bytes.extend_from_slice(&signature.encode());
        Ok(SignatureBytes::Native(bytes.into()))
    }

    fn hash_alg(&self) -> HashAlgorithm {
        SigningKey::hash_alg(self.0)
    }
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
