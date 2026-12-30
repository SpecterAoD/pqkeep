//! Self-signatures of the generated certificate. rPGP marks none of their subpackets as critical;
//! RFC 9580 asks for it on the creation time (5.2.3.11) and the key flags (5.2.3.29).

use std::num::NonZero;

use pgp::composed::{SignedKeyDetails, SignedSecretKey, SignedSecretSubKey};
use pgp::crypto::aead::AeadAlgorithm;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::errors::Result;
use pgp::packet::{
    Features, KeyFlags, PacketTrait, SecretKey, SecretSubkey, SignatureConfig, SignatureType,
    Subpacket, SubpacketData, UserId,
};
use pgp::types::{CompressionAlgorithm, ExpirationDuration, KeyDetails as _, Password, Timestamp};
use rand::CryptoRng;

use crate::pgp_signer::HedgedSigner;

/// Binds user ID and encryption subkey to the primary key; both keys end `lifetime` seconds after their creation.
pub(super) fn signed(
    rng: &mut (impl CryptoRng + ?Sized),
    primary: SecretKey,
    sub: SecretSubkey,
    id: UserId,
    lifetime: Option<NonZero<u32>>,
) -> Result<SignedSecretKey> {
    let pw = Password::empty();
    let public = primary.public_key();
    let signer = HedgedSigner(&primary);

    let now = Timestamp::now();
    let mut times = vec![now];
    // Others judge a signature by the self-signature of its time: without this one, a new export would invalidate
    // every signature made before it. The newer one still wins, and both have the same end.
    if lifetime.is_some() && public.created_at() < now {
        times.push(public.created_at());
    }
    let mut direct = Vec::new();
    for time in times {
        let mut properties = primary_properties()?;
        properties.extend(expiry(lifetime)?);
        let config = signature_config(rng, &primary, SignatureType::Key, time, properties)?;
        direct.push(config.sign_key(&signer, &pw, public)?);
    }

    let main_id = vec![Subpacket::regular(SubpacketData::IsPrimary(true))?];
    let certification = signature_config(rng, &primary, SignatureType::CertPositive, now, main_id)?
        .sign_certification(&signer, public, &pw, id.tag(), &id)?;

    let mut flags = KeyFlags::default();
    flags.set_encrypt_comms(true);
    flags.set_encrypt_storage(true);
    let mut properties = vec![Subpacket::critical(SubpacketData::KeyFlags(flags))?];
    properties.extend(expiry(lifetime)?);
    let binding = signature_config(rng, &primary, SignatureType::SubkeyBinding, now, properties)?
        .sign_subkey_binding(&signer, public, &pw, sub.public_key())?;

    let user = id.into_signed(certification);
    let details = SignedKeyDetails::new(vec![], direct, vec![user], vec![]);
    let sub = SignedSecretSubKey::new(sub, vec![binding]);
    Ok(SignedSecretKey::new(primary, details, vec![], vec![sub]))
}

/// Key expiration time, critical (RFC 9580, 5.2.3.13).
fn expiry(lifetime: Option<NonZero<u32>>) -> Result<Option<Subpacket>> {
    lifetime
        .map(|secs| {
            let duration = ExpirationDuration::from_secs(secs);
            Subpacket::critical(SubpacketData::KeyExpirationTime(duration))
        })
        .transpose()
}

/// Signature by the primary key: creation time `made`, issuer and `properties` in the hashed area.
pub(super) fn signature_config(
    rng: &mut (impl CryptoRng + ?Sized),
    primary: &SecretKey,
    typ: SignatureType,
    made: Timestamp,
    properties: Vec<Subpacket>,
) -> Result<SignatureConfig> {
    let mut config = SignatureConfig::from_key(rng, primary, typ)?;
    config.hashed_subpackets = vec![
        Subpacket::critical(SubpacketData::SignatureCreationTime(made))?,
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint()))?,
    ];
    config.hashed_subpackets.extend(properties);
    Ok(config)
}

/// Key flags, features and preferences (= pre-filter allow-list) for the direct key signature.
fn primary_properties() -> Result<Vec<Subpacket>> {
    let mut flags = KeyFlags::default();
    flags.set_certify(true);
    flags.set_sign(true);
    let mut features = Features::default();
    features.set_seipd_v2(true);
    let hashes = [
        HashAlgorithm::Sha3_512,
        HashAlgorithm::Sha3_256,
        HashAlgorithm::Sha512,
        HashAlgorithm::Sha256,
    ];
    let aes = SymmetricKeyAlgorithm::AES256;
    Ok(vec![
        Subpacket::critical(SubpacketData::KeyFlags(flags))?,
        Subpacket::regular(SubpacketData::Features(features))?,
        Subpacket::regular(SubpacketData::PreferredSymmetricAlgorithms(
            [aes].into_iter().collect(),
        ))?,
        Subpacket::regular(SubpacketData::PreferredHashAlgorithms(
            hashes.into_iter().collect(),
        ))?,
        Subpacket::regular(SubpacketData::PreferredCompressionAlgorithms(
            [CompressionAlgorithm::Uncompressed].into_iter().collect(),
        ))?,
        Subpacket::regular(SubpacketData::PreferredAeadAlgorithms(
            [(aes, AeadAlgorithm::Ocb)].into_iter().collect(),
        ))?,
    ])
}
