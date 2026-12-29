//! Certificates, self-signatures and revocations with arbitrary times, built with rPGP at runtime (#499).
#![allow(clippy::unwrap_used)]

use std::num::NonZero;

use pgp::composed::{
    EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedPublicKey, SignedSecretKey,
    SubkeyParamsBuilder,
};
use pgp::packet::{
    KeyFlags, RevocationCode, Signature, SignatureConfig, SignatureType, Subpacket, SubpacketData,
};
use pgp::types::{ExpirationDuration, KeyVersion, Password, Timestamp};

pub const DAY: u32 = 86_400;

fn rng() -> rand::rand_core::UnwrapErr<rand::rngs::SysRng> {
    rand::rand_core::UnwrapErr(rand::rngs::SysRng)
}

/// The time `days` days ago.
pub fn ago(days: u32) -> u32 {
    Timestamp::now().as_secs() - days * DAY
}

/// 100-day-old key: primary and subkey 0 sign, subkey 1 encrypts.
pub fn key() -> SignedSecretKey {
    key_of(KeyType::MlDsa65Ed25519, KeyType::MlKem768X25519)
}

/// The same with these algorithms.
pub fn key_of(sign: KeyType, encrypt: KeyType) -> SignedSecretKey {
    let created = Timestamp::from_secs(ago(100));
    let sub = |key_type, sign, encrypt| {
        SubkeyParamsBuilder::default()
            .version(KeyVersion::V6)
            .key_type(key_type)
            .created_at(created)
            .can_sign(sign)
            .can_encrypt(encrypt)
            .build()
            .unwrap()
    };
    SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(sign.clone())
        .created_at(created)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("V <v@example.org>".into())
        .subkeys(vec![
            sub(sign, true, EncryptionCaps::None),
            sub(encrypt, false, EncryptionCaps::All),
        ])
        .build()
        .unwrap()
        .generate(&mut rng())
        .unwrap()
}

pub fn lasting(days: u32) -> SubpacketData {
    SubpacketData::KeyExpirationTime(ExpirationDuration::from_secs(
        NonZero::new(days * DAY).unwrap(),
    ))
}

pub fn config(
    signer: &impl pgp::types::SigningKey,
    typ: SignatureType,
    at: u32,
    extra: Vec<SubpacketData>,
) -> SignatureConfig {
    let mut config = SignatureConfig::from_key(&mut rng(), signer, typ).unwrap();
    let base = [
        SubpacketData::SignatureCreationTime(Timestamp::from_secs(at)),
        SubpacketData::IssuerFingerprint(signer.fingerprint()),
    ];
    config.hashed_subpackets = base
        .into_iter()
        .chain(extra)
        .map(|data| Subpacket::regular(data).unwrap())
        .collect();
    config
}

/// Self-signature of the primary key.
pub fn direct(key: &SignedSecretKey, at: u32, mut extra: Vec<SubpacketData>) -> Signature {
    let mut flags = KeyFlags::default();
    flags.set_certify(true);
    flags.set_sign(true);
    extra.push(SubpacketData::KeyFlags(flags));
    let primary = &key.primary_key;
    config(primary, SignatureType::Key, at, extra)
        .sign_key(primary, &Password::empty(), primary.public_key())
        .unwrap()
}

pub fn reason(code: Option<RevocationCode>) -> Vec<SubpacketData> {
    code.map(|code| SubpacketData::RevocationReason(code, Vec::new().into()))
        .into_iter()
        .collect()
}

pub fn revoked(key: &SignedSecretKey, at: u32, code: Option<RevocationCode>) -> SignedPublicKey {
    let primary = &key.primary_key;
    let revocation = config(primary, SignatureType::KeyRevocation, at, reason(code))
        .sign_key(primary, &Password::empty(), primary.public_key())
        .unwrap();
    let mut public = key.to_public_key();
    public.details.direct_signatures = vec![direct(key, ago(100), vec![])];
    public.details.revocation_signatures.push(revocation);
    public
}

/// Binding or revocation of a subkey.
pub fn on_subkey(
    key: &SignedSecretKey,
    index: usize,
    typ: SignatureType,
    at: u32,
    mut extra: Vec<SubpacketData>,
) -> Signature {
    let (primary, subkey) = (&key.primary_key, &key.secret_subkeys[index].key);
    if typ == SignatureType::SubkeyBinding {
        let mut flags = KeyFlags::default();
        flags.set_sign(index == 0);
        flags.set_encrypt_storage(index == 1);
        extra.push(SubpacketData::KeyFlags(flags));
        if index == 0 {
            let back = config(subkey, SignatureType::KeyBinding, at, vec![])
                .sign_primary_key_binding(
                    subkey,
                    subkey.public_key(),
                    &Password::empty(),
                    primary.public_key(),
                )
                .unwrap();
            extra.push(SubpacketData::EmbeddedSignature(Box::new(back)));
        }
    }
    config(primary, typ, at, extra)
        .sign_subkey_binding(
            primary,
            primary.public_key(),
            &Password::empty(),
            subkey.public_key(),
        )
        .unwrap()
}

/// Certificate with exactly these self-signatures.
pub fn with_direct(key: &SignedSecretKey, signatures: Vec<Signature>) -> SignedPublicKey {
    let mut public = key.to_public_key();
    public.details.direct_signatures = signatures;
    public
}
