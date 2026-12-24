//! Full flow: generate, protect, unlock; the restored secret yields the same public key.

// DE: Tests dürfen unwrap/expect nutzen (auch in Hilfsfunktionen); Produktionscode nicht.
// EN: Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use pqkeep::Error;
use pqkeep::age::age_key;
use pqkeep::crypto::protect::{self, AAD_DOMAIN};
use pqkeep::crypto::{KeyAlgorithm, SecretBytes, aead, rng};
use pqkeep::openpgp::pgp_key;
use pqkeep_container::test_support::fixture::min_params;

const META: &[u8] = b"name=Test;org=Example";

/// Protects and unlocks `secret`; the restored secret must be identical.
fn survives(alg: KeyAlgorithm, secret: &[u8]) -> SecretBytes {
    let pass = common::random_passphrase();
    let p = protect::protect(&pass, alg, secret, &min_params(), META).unwrap();
    let restored = protect::unprotect(pass.as_ref(), &p, META).unwrap();
    assert_eq!(restored.expose(), secret);
    restored
}

#[test]
fn age_key_survives_protection() {
    let (seed, public) = age_key::generate().unwrap();
    let restored = survives(pqkeep::AGE_HYBRID, seed.expose());
    assert_eq!(age_key::public_from_seed(restored.expose()), Ok(public));
}

#[test]
fn pgp_key_survives_protection() {
    let (secret, public) = pgp_key::generate().unwrap();
    let restored = survives(pqkeep::PGP_HYBRID, secret.expose());
    assert_eq!(pgp_key::public_from_secret(restored.expose()), Ok(public));
}

#[test]
fn fresh_salt_nonce_and_ciphertext_each_time() {
    let pass = common::random_passphrase();
    let key = rng::secret(aead::KEY_LEN).unwrap();
    let params = min_params();
    let a = protect::protect(&pass, pqkeep::AGE_HYBRID, key.expose(), &params, META).unwrap();
    let b = protect::protect(&pass, pqkeep::AGE_HYBRID, key.expose(), &params, META).unwrap();
    assert_ne!(a.salt, b.salt);
    assert_ne!(a.nonce, b.nonce);
    assert_ne!(a.ciphertext, b.ciphertext);
    assert_eq!(a.salt.len(), 32);
}

#[test]
fn secret_length_must_match_algorithm() {
    let pass = common::random_passphrase();
    for alg in pqkeep::KEY_ALGORITHMS {
        let wrong = vec![0u8; alg.secret_len() + 1];
        let err = protect::protect(&pass, alg, &wrong, &min_params(), META).err();
        assert_eq!(
            err,
            Some(Error::InvalidInput { field: "secret" }),
            "{alg:?}"
        );
    }
}

#[test]
fn weak_parameters_rejected_on_protect() {
    let pass = common::random_passphrase();
    let key = rng::secret(aead::KEY_LEN).unwrap();
    let mut weak = min_params();
    weak.iterations = 1;
    let err = protect::protect(&pass, pqkeep::AGE_HYBRID, key.expose(), &weak, META).err();
    assert_eq!(err, Some(Error::KdfParams));
}

#[test]
fn algorithm_ids_roundtrip() {
    for alg in pqkeep::KEY_ALGORITHMS {
        assert_eq!(
            KeyAlgorithm::from_id(alg.id(), &pqkeep::KEY_ALGORITHMS),
            Ok(alg)
        );
    }
    assert_eq!(
        KeyAlgorithm::from_id("RSA-4096", &pqkeep::KEY_ALGORITHMS),
        Err(Error::Unsupported)
    );
    assert_eq!(
        KeyAlgorithm::from_id("", &pqkeep::KEY_ALGORITHMS),
        Err(Error::Unsupported)
    );
}

#[test]
fn aad_is_unambiguous() {
    // DE: Verschiebung zwischen Salt und Metadaten darf nicht dieselbe AAD ergeben.
    // EN: Shifting bytes between salt and metadata must not produce the same AAD.
    let p = min_params();
    let alg = pqkeep::AGE_HYBRID;
    let a = protect::associated_data(alg, &p, b"saltsaltsaltsalt1", b"meta");
    let b = protect::associated_data(alg, &p, b"saltsaltsaltsalt", b"1meta");
    assert_ne!(a, b);
    assert!(a.starts_with(AAD_DOMAIN));
}
