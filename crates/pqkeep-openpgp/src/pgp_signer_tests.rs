//! Every signature uses the hedged variant of ML-DSA (RFC 9980, 5.1.2 and 9.3).
#![allow(clippy::unwrap_used, clippy::panic)]

use pgp::composed::{Deserializable, DetachedSignature, Message, SignedSecretKey};
use pgp::packet::Signature;
use pgp::types::VerifyingKey as _;

use super::*;
use crate::pgp_key::{generate, signed_key};

const ED25519: usize = 64;

fn key() -> SignedSecretKey {
    let (secret, _) = generate().unwrap();
    signed_key(secret.expose(), 1_766_188_800, "Test <t@example.org>").unwrap()
}

fn raw(signature: &Signature) -> Vec<u8> {
    let Some(SignatureBytes::Native(bytes)) = signature.signature() else {
        panic!("native signature expected");
    };
    bytes.to_vec()
}

/// `deterministic` is the same signature (same salt, same subpackets) made again by rPGP. The equal
/// Ed25519 half shows that both signed the same digest.
fn assert_hedged(signature: &Signature, deterministic: &Signature) {
    let (ours, theirs) = (raw(signature), raw(deterministic));
    assert_eq!(ours.len(), theirs.len());
    assert_eq!(ours[..ED25519], theirs[..ED25519], "same digest");
    assert_ne!(ours[ED25519..], theirs[ED25519..], "deterministic ML-DSA");
}

#[test]
fn signing_the_same_digest_twice_differs_only_in_the_ml_dsa_half() {
    let key = key();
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
    assert_eq!(first[..ED25519], second[..ED25519]);
    assert_ne!(first[ED25519..], second[ED25519..]);
    // Control: rPGP repeats itself. If this fails, rPGP signs hedged and this module can go.
    assert_eq!(sign(primary), sign(primary));
}

#[test]
fn weak_hash_algorithms_are_refused() {
    let key = key();
    let signer = HedgedSigner(&key.primary_key);
    for hash in [HashAlgorithm::Sha1, HashAlgorithm::Md5] {
        assert!(signer.sign(&Password::empty(), hash, &[7; 20]).is_err());
    }
}

#[test]
fn self_signatures_are_hedged() {
    let key = key();
    let (primary, pw) = (&key.primary_key, Password::empty());
    let public = primary.public_key();

    let direct = &key.details.direct_signatures[0];
    let again = direct.config().unwrap().clone();
    assert_hedged(direct, &again.sign_key(primary, &pw, public).unwrap());

    let user = &key.details.users[0];
    let again = user.signatures[0].config().unwrap().clone();
    let again = again
        .sign_certification(primary, public, &pw, pgp::types::Tag::UserId, &user.id)
        .unwrap();
    assert_hedged(&user.signatures[0], &again);

    let sub = &key.secret_subkeys[0];
    let again = sub.signatures[0].config().unwrap().clone();
    let again = again
        .sign_subkey_binding(primary, public, &pw, sub.key.public_key())
        .unwrap();
    assert_hedged(&sub.signatures[0], &again);
}

#[test]
fn detached_signatures_are_hedged() {
    let key = key();
    let mut armored = Vec::new();
    crate::pgp_cert::sign_into(&key, &b"text"[..], &mut armored).unwrap();
    let (detached, _) = DetachedSignature::from_armor_single(&armored[..]).unwrap();
    let again = detached.signature.config().unwrap().clone();
    let again = again
        .sign(&key.primary_key, &Password::empty(), &b"text"[..])
        .unwrap();
    assert_hedged(&detached.signature, &again);
}

#[test]
fn signatures_inside_a_message_are_hedged() {
    let key = key();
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
    assert_hedged(signature, &again);
}
