//! Whole OpenPGP calls as in PQKeep's `crypto/pgp_key.rs` and `files/pgp_io.rs` (RFC 9980, v6 key).
//! External parts: 0 certificate, 1 encrypted file, 2 detached signature.

use crate::fill;
use crate::io::{Damaged, PLAIN_LEN, Plain, PlainSink, Same, copy, part};
use pgp::composed::{
    Deserializable, DetachedSignature, KeyDetails, Message, MessageBuilder, SignedPublicKey,
    SignedSecretKey, SignedSecretSubKey, SubpacketConfig,
};
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::crypto::{ml_dsa65_ed25519, ml_kem768_x25519};
use pgp::packet::{self, Features, KeyFlags, PubKeyInner, Subpacket, SubpacketData, UserId};
use pgp::ser::Serialize;
use pgp::types::{
    CompressionAlgorithm, KeyDetails as _, KeyVersion, PacketHeaderVersion, Password,
    PlainSecretParams, PublicParams, SecretParams, Timestamp,
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::hint::black_box;
use std::io::{BufReader, Read, Write};
use zeroize::Zeroize;

const CREATED: u32 = 1_700_000_000;
fn rng() -> UnwrapErr<SysRng> {
    UnwrapErr(SysRng)
}

/// Ed25519, ML-DSA-65 seed, X25519, ML-KEM-768 seed (d, z).
struct Seeds([u8; 32], [u8; 32], [u8; 32], [u8; 64]);

impl Seeds {
    fn fill(&mut self) {
        fill(&mut self.0, (0x63, 15));
        fill(&mut self.1, (0x1D, 27));
        fill(&mut self.2, (0x95, 21));
        fill(&mut self.3[..32], (0x51, 13));
        fill(&mut self.3[32..], (0xA7, 7));
    }

    fn wipe(&mut self) {
        self.0.zeroize();
        self.1.zeroize();
        self.2.zeroize();
        self.3.zeroize();
    }
}

fn with_seeds<R>(f: impl FnOnce(&Seeds) -> R) -> R {
    let mut seeds = Seeds([0; 32], [0; 32], [0; 32], [0; 64]);
    seeds.fill();
    let result = f(black_box(&seeds));
    seeds.wipe();
    result
}

/// Harness only, no provider.
#[inline(never)]
pub fn null(_: &[u8]) -> bool {
    crate::random::null(&[32, 32, 32, 32, 32, 32]);
    let ok = with_seeds(|seeds| seeds.0[0] == 0x63);
    let mut sink = PlainSink { at: 0, same: true };
    let source = Plain {
        at: 0,
        len: PLAIN_LEN,
    };
    copy(source, &mut sink).is_ok() && sink.same && ok
}

fn inner(algorithm: PublicKeyAlgorithm, public: PublicParams) -> PubKeyInner {
    let created = Timestamp::from_secs(CREATED);
    PubKeyInner::new(KeyVersion::V6, algorithm, created, None, public).unwrap()
}

fn primary_key(seeds: &Seeds) -> packet::SecretKey {
    let secret = ml_dsa65_ed25519::SecretKey::try_from_bytes(seeds.0, seeds.1).unwrap();
    let public = PublicParams::MlDsa65Ed25519((&secret).into());
    let public = inner(PublicKeyAlgorithm::MlDsa65Ed25519, public);
    packet::SecretKey::new(
        packet::PublicKey::from_inner(public).unwrap(),
        SecretParams::Plain(PlainSecretParams::MlDsa65Ed25519(secret)),
    )
    .unwrap()
}

fn subkey(seeds: &Seeds) -> packet::SecretSubkey {
    let secret = ml_kem768_x25519::SecretKey::try_from_bytes(seeds.2, seeds.3).unwrap();
    let public = PublicParams::MlKem768X25519((&secret).into());
    let public = inner(PublicKeyAlgorithm::MlKem768X25519, public);
    packet::SecretSubkey::new(
        packet::PublicSubkey::from_inner(public).unwrap(),
        SecretParams::Plain(PlainSecretParams::MlKem768X25519(secret)),
    )
    .unwrap()
}

/// PQKeep rebuilds and signs the key for every call.
fn signed_key() -> SignedSecretKey {
    // Its signature salts are public, the first draw of `encrypt_to` is the session key.
    crate::random::stream(1);
    let (primary, sub) = with_seeds(|seeds| (primary_key(seeds), subkey(seeds)));
    let mut flags = KeyFlags::default();
    flags.set_certify(true);
    flags.set_sign(true);
    let mut features = Features::default();
    features.set_seipd_v2(true);
    let id = UserId::from_str(PacketHeaderVersion::default(), "experiment").unwrap();
    let (cipher, aead) = (SymmetricKeyAlgorithm::AES256, AeadAlgorithm::Ocb);
    let details = KeyDetails::new(
        Some(id),
        vec![],
        vec![],
        flags,
        features,
        [cipher].into_iter().collect(),
        [HashAlgorithm::Sha3_512].into_iter().collect(),
        [CompressionAlgorithm::Uncompressed].into_iter().collect(),
        [(cipher, aead)].into_iter().collect(),
    )
    .sign(
        &mut rng(),
        &primary,
        primary.public_key(),
        &Password::empty(),
    )
    .unwrap();
    let mut flags = KeyFlags::default();
    flags.set_encrypt_comms(true);
    flags.set_encrypt_storage(true);
    let binding = sub
        .sign(
            &mut rng(),
            &primary,
            primary.public_key(),
            &Password::empty(),
            flags,
            None,
        )
        .unwrap();
    SignedSecretKey::new(
        primary,
        details,
        vec![],
        vec![SignedSecretSubKey::new(sub, vec![binding])],
    )
}

pub fn certificate() -> Vec<u8> {
    signed_key().to_public_key().to_bytes().unwrap()
}

pub fn encrypt_to(external: &[u8], len: usize, target: impl Write) -> bool {
    let certificate = SignedPublicKey::from_bytes(part(external, 0)).unwrap();
    let source = BufReader::new(Plain { at: 0, len });
    let mut builder = MessageBuilder::from_reader("", source).seipd_v2(
        &mut rng(),
        SymmetricKeyAlgorithm::AES256,
        AeadAlgorithm::Ocb,
        ChunkSize::default(),
    );
    builder
        .encrypt_to_key(&mut rng(), &certificate.public_subkeys[0])
        .unwrap();
    builder.to_writer(&mut rng(), target).is_ok()
}

/// The output must be the very file the search patterns were computed from.
#[inline(never)]
pub fn encrypt(external: &[u8]) -> bool {
    let mut target = Same {
        expected: part(external, 1),
        same: true,
    };
    encrypt_to(external, PLAIN_LEN, &mut target) && target.complete()
}

fn decrypt_from(
    file: impl Read + std::fmt::Debug + Send,
    sink: &mut PlainSink,
) -> std::io::Result<()> {
    let key = signed_key();
    let message = Message::from_bytes(BufReader::new(file)).unwrap();
    let message = message.decrypt(&Password::empty(), &key);
    copy(message.map_err(std::io::Error::other)?, sink)
}

pub fn decrypt_file(file: &[u8], len: usize) -> bool {
    let mut sink = PlainSink { at: 0, same: true };
    decrypt_from(file, &mut sink).is_ok() && sink.same && sink.at == len
}

#[inline(never)]
pub fn decrypt(external: &[u8]) -> bool {
    decrypt_file(part(external, 1), PLAIN_LEN)
}

/// Refused at the final tag, after the plaintext was released.
#[inline(never)]
pub fn damaged(external: &[u8]) -> bool {
    let mut sink = PlainSink { at: 0, same: true };
    decrypt_from(Damaged(part(external, 1)), &mut sink).is_err() && sink.same && sink.at > 0
}

/// Like PQKeep, except for the fixed time: otherwise the signature could not be recomputed.
pub fn sign_to(len: usize, target: &mut impl Write) -> bool {
    let key = signed_key();
    let key = &key.primary_key;
    let hashed = vec![
        Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint())).unwrap(),
        Subpacket::critical(SubpacketData::SignatureCreationTime(Timestamp::from_secs(
            CREATED,
        )))
        .unwrap(),
    ];
    let signature = DetachedSignature::sign_binary_data_with_subpackets(
        &mut rng(),
        key,
        &Password::empty(),
        HashAlgorithm::Sha3_512,
        Plain { at: 0, len },
        SubpacketConfig::UserDefined {
            hashed,
            unhashed: vec![],
        },
    )
    .unwrap();
    target.write_all(&signature.to_bytes().unwrap()).is_ok()
}

#[inline(never)]
pub fn sign(external: &[u8]) -> bool {
    let mut target = Same {
        expected: part(external, 2),
        same: true,
    };
    sign_to(PLAIN_LEN, &mut target) && target.complete()
}
