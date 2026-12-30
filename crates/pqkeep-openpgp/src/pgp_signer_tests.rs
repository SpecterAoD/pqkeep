//! Every signature uses the hedged variant of ML-DSA (RFC 9980, 5.1.2 and 9.3).
#![allow(clippy::unwrap_used, clippy::panic)]

use pgp::composed::{Deserializable, DetachedSignature, Message, SignedSecretKey};
use pgp::packet::Signature;
use pgp::types::VerifyingKey as _;

use super::*;
use crate::pgp_key::{PGP_HYBRID, PGP_HYBRID_LEVEL5, signed_key};

/// One key of each kind and the length of the `EdDSA` half of its signatures.
fn keys() -> [(SignedSecretKey, usize); 2] {
    [(PGP_HYBRID, 64), (PGP_HYBRID_LEVEL5, 114)].map(|(kind, eddsa)| {
        let secret = pqkeep_container::crypto::rng::secret(kind.secret_len()).unwrap();
        let key = signed_key(secret.expose(), 1_766_188_800, "Test <t@example.org>", None);
        (key.unwrap(), eddsa)
    })
}

fn raw(signature: &Signature) -> Vec<u8> {
    let Some(SignatureBytes::Native(bytes)) = signature.signature() else {
        panic!("native signature expected");
    };
    bytes.to_vec()
}

/// `deterministic` is the same signature (same salt, same subpackets) made again by rPGP. The equal
/// `EdDSA` half shows that both signed the same digest.
fn assert_hedged(signature: &Signature, deterministic: &Signature, eddsa: usize) {
    let (ours, theirs) = (raw(signature), raw(deterministic));
    assert_eq!(ours.len(), theirs.len());
    assert_eq!(ours[..eddsa], theirs[..eddsa], "same digest");
    assert_ne!(ours[eddsa..], theirs[eddsa..], "deterministic ML-DSA");
}

#[test]
fn signing_the_same_digest_twice_differs_only_in_the_ml_dsa_half() {
    for (key, eddsa) in keys() {
        let (primary, pw, hash) = (&key.primary_key, Password::empty(), HashAlgorithm::Sha3_512);
        let sign = |signer: &dyn SigningKey| {
            let signature = signer.sign(&pw, hash, &[7; 64]).unwrap();
            primary
                .public_key()
                .verify(hash, &[7; 64], &signature)
                .unwrap();
            let SignatureBytes::Native(bytes) = signature else {
                panic!("native signature expected");
            };
            bytes.to_vec()
        };
        let (first, second) = (sign(&HedgedSigner(primary)), sign(&HedgedSigner(primary)));
        assert_eq!(first[..eddsa], second[..eddsa]);
        assert_ne!(first[eddsa..], second[eddsa..]);
        // Control: rPGP repeats itself. If this fails, rPGP signs hedged and this module can go.
        assert_eq!(sign(primary), sign(primary));
    }
}

#[test]
fn weak_hash_algorithms_are_refused() {
    let [(level3, _), (level5, _)] = keys();
    let sign = |key: &SignedSecretKey, hash: HashAlgorithm| {
        let digest = vec![7; hash.digest_size().unwrap()];
        HedgedSigner(&key.primary_key)
            .sign(&Password::empty(), hash, &digest)
            .is_ok()
    };
    for key in [&level3, &level5] {
        assert!(sign(key, HashAlgorithm::Sha3_512), "control");
        for hash in [HashAlgorithm::Sha1, HashAlgorithm::Md5] {
            assert!(!sign(key, hash));
        }
    }
    // Ed448 needs at least 512 bits (RFC 9580, 5.2.3.5).
    assert!(sign(&level3, HashAlgorithm::Sha3_256));
    for hash in [
        HashAlgorithm::Sha256,
        HashAlgorithm::Sha384,
        HashAlgorithm::Sha3_256,
    ] {
        assert!(!sign(&level5, hash), "{hash}");
    }
}

#[test]
fn self_signatures_are_hedged() {
    for (key, eddsa) in keys() {
        let (primary, pw) = (&key.primary_key, Password::empty());
        let public = primary.public_key();

        let direct = &key.details.direct_signatures[0];
        let again = direct.config().unwrap().clone();
        assert_hedged(
            direct,
            &again.sign_key(primary, &pw, public).unwrap(),
            eddsa,
        );

        let user = &key.details.users[0];
        let again = user.signatures[0].config().unwrap().clone();
        let again = again
            .sign_certification(primary, public, &pw, pgp::types::Tag::UserId, &user.id)
            .unwrap();
        assert_hedged(&user.signatures[0], &again, eddsa);

        let sub = &key.secret_subkeys[0];
        let again = sub.signatures[0].config().unwrap().clone();
        let again = again
            .sign_subkey_binding(primary, public, &pw, sub.key.public_key())
            .unwrap();
        assert_hedged(&sub.signatures[0], &again, eddsa);
    }
}

#[test]
fn revocations_are_hedged() {
    use crate::pgp_revoke::{RevocationReason, revocation_certificate};
    for (key, eddsa) in keys() {
        let (primary, now) = (&key.primary_key, pgp::types::Timestamp::now());
        let certificate = revocation_certificate(primary, RevocationReason::Retired, now).unwrap();
        let revocation = &certificate.details.revocation_signatures[0];
        let again = revocation.config().unwrap().clone();
        let again = again
            .sign_key(primary, &Password::empty(), primary.public_key())
            .unwrap();
        assert_hedged(revocation, &again, eddsa);
    }
}

#[test]
fn detached_signatures_are_hedged() {
    for (key, eddsa) in keys() {
        let mut armored = Vec::new();
        crate::pgp_cert::sign_into(&key, &b"text"[..], &mut armored).unwrap();
        let (detached, _) = DetachedSignature::from_armor_single(&armored[..]).unwrap();
        let again = detached.signature.config().unwrap().clone();
        let again = again
            .sign(&key.primary_key, &Password::empty(), &b"text"[..])
            .unwrap();
        assert_hedged(&detached.signature, &again, eddsa);
    }
}

#[test]
fn signatures_inside_a_message_are_hedged() {
    for (key, eddsa) in keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        std::fs::write(path("source"), b"text").unwrap();
        crate::pgp_encrypt::tests::encrypt_and_sign(&path("source"), &path("message"), &key);
        let message = std::fs::read(path("message")).unwrap();
        let message = Message::from_bytes(&message[..]).unwrap();
        let mut message = message.decrypt(&Password::empty(), &key).unwrap();
        assert_eq!(message.as_data_vec().unwrap(), b"text");
        let Message::Signed { reader, .. } = &message else {
            panic!("signed message expected");
        };
        let signature = reader.signature(0).unwrap().unwrap();
        let again = signature.config().unwrap().clone();
        let again = again
            .sign(&key.primary_key, &Password::empty(), &b"text"[..])
            .unwrap();
        assert_hedged(signature, &again, eddsa);
    }
}
