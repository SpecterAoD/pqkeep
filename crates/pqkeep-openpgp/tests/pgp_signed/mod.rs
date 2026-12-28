//! Signed packets for messages to a key of our own, decrypted with `pgp_decrypt_verify_file` (#619).

use std::sync::{LazyLock, Mutex, PoisonError};

use pgp::composed::{ArmorOptions, SignedPublicKey, SignedSecretKey};
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::packet::{
    LiteralData, PacketTrait, Signature, SignatureType, SignatureVersionSpecific, SubpacketData,
};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, Password, SigningKey};
use pqkeep_container::Error;

use crate::pgp_fixture::{ago, config, key};
use crate::pgp_message::Own;

/// Creating keys takes the most time.
pub static OWN: LazyLock<Mutex<Own>> = LazyLock::new(|| Mutex::new(Own::new()));
pub static SIGNER: LazyLock<SignedSecretKey> = LazyLock::new(key);
pub static OTHER: LazyLock<SignedSecretKey> = LazyLock::new(key);

pub const fn field(field: &'static str) -> Error {
    Error::InvalidInput { field }
}

pub fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xC0 | tag, 0xFF];
    out.extend(u32::try_from(body.len()).unwrap().to_be_bytes());
    out.extend(body);
    out
}

pub fn literal(data: &[u8]) -> Vec<u8> {
    let literal = LiteralData::from_bytes("", data.to_vec().into()).unwrap();
    let mut out = Vec::new();
    literal.to_writer_with_header(&mut out).unwrap();
    out
}

/// A signature and the one-pass signature that announces it.
#[derive(Clone)]
pub struct Signed {
    pub one_pass: Vec<u8>,
    pub signature: Vec<u8>,
}

pub fn packets(signature: &Signature, fingerprint: &[u8]) -> Signed {
    let config = signature.config().unwrap();
    let SignatureVersionSpecific::V6 { salt } = &config.version_specific else {
        unreachable!()
    };
    let head = [
        6,
        config.typ.into(),
        config.hash_alg.into(),
        config.pub_alg.into(),
    ];
    let length = [u8::try_from(salt.len()).unwrap()];
    Signed {
        one_pass: packet(4, &[&head[..], &length, salt, fingerprint, &[1]].concat()),
        signature: packet(2, &signature.to_bytes().unwrap()),
    }
}

pub fn sign_with(
    signer: &impl SigningKey,
    typ: SignatureType,
    at: u32,
    extra: Vec<SubpacketData>,
    data: &[u8],
) -> Signed {
    let signature = config(signer, typ, at, extra).sign(signer, &Password::empty(), data);
    packets(&signature.unwrap(), signer.fingerprint().as_bytes())
}

pub fn sign(key: &SignedSecretKey, data: &[u8]) -> Signed {
    sign_with(
        &key.primary_key,
        SignatureType::Binary,
        ago(1),
        vec![],
        data,
    )
}

/// Decrypts with the largest chunk: then the least memory is left.
pub fn verify_with(certificate: &SignedPublicKey, message: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("signer.asc");
    std::fs::write(
        &path,
        certificate
            .to_armored_string(ArmorOptions::default())
            .unwrap(),
    )
    .unwrap();
    let mode = (AeadAlgorithm::Ocb, ChunkSize::C4MiB);
    let run = |source: &_, target: &_, key: &_, created| {
        pqkeep_openpgp::pgp_decrypt_verify_file(source, target, key, created, &path)
    };
    let own = OWN.lock().unwrap_or_else(PoisonError::into_inner);
    let (plain, fingerprint) = own.decrypt_by(&message.concat(), mode, |_| (), run)?;
    assert_eq!(
        fingerprint,
        pqkeep_openpgp::hex(certificate.fingerprint().as_bytes())
    );
    Ok(plain)
}

pub fn verify(message: &[Vec<u8>]) -> Result<Vec<u8>, Error> {
    verify_with(&SIGNER.to_public_key(), message)
}

pub fn one_pass(signed: &Signed, data: &[u8]) -> Vec<Vec<u8>> {
    vec![
        signed.one_pass.clone(),
        literal(data),
        signed.signature.clone(),
    ]
}
