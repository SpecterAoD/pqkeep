//! Operations of the libraries PQKeep uses, called directly, each with its secrets marked.

use bytes::BytesMut;
use ed25519_dalek::Signer;
use ml_dsa::{MlDsa65, MlDsa87};
use ml_kem::kem::{Decapsulate, FromSeed, KeyExport};
use ml_kem::{MlKem768, MlKem1024};
use pgp::crypto::aead::AeadAlgorithm;
use pgp::crypto::aes_kw;
use pgp::crypto::sym::SymmetricKeyAlgorithm::AES256;

use crate::Case;
use crate::memcheck::{secret, tracked};

pub const CASES: &[Case] = &[
    ("aes-gcm-seal", || seal(AeadAlgorithm::Gcm)),
    ("aes-gcm-open", || open(AeadAlgorithm::Gcm, false)),
    ("aes-gcm-open-damaged", || open(AeadAlgorithm::Gcm, true)),
    ("aes-ocb-seal", || seal(AeadAlgorithm::Ocb)),
    ("aes-ocb-open", || open(AeadAlgorithm::Ocb, false)),
    ("aes-ocb-open-damaged", || open(AeadAlgorithm::Ocb, true)),
    ("aes-kw-wrap", wrap_key),
    ("aes-kw-unwrap", unwrap_key),
    ("hkdf-sha256", hkdf),
    ("x25519", x25519),
    ("x448", x448),
    ("ed25519-sign", ed25519),
    ("ed448-sign", ed448),
    ("ml-kem-768-keygen", keygen_768),
    ("ml-kem-1024-keygen", keygen_1024),
    ("ml-kem-768-encaps", encaps_768),
    ("ml-kem-1024-encaps", encaps_1024),
    ("ml-kem-768-decaps", || decaps_768(false)),
    ("ml-kem-768-decaps-damaged", || decaps_768(true)),
    ("ml-kem-1024-decaps", || decaps_1024(false)),
    ("ml-kem-1024-decaps-damaged", || decaps_1024(true)),
    ("ml-dsa-65-keygen", keygen_dsa_65),
    ("ml-dsa-87-keygen", keygen_dsa_87),
    ("ml-dsa-65-sign", ml_dsa_65),
    ("ml-dsa-87-sign", ml_dsa_87),
    ("argon2id", argon2id),
    ("passphrase-nfkc", passphrase),
];

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).expect("random numbers");
    bytes
}

/// Random bytes marked as secret.
fn marked<const N: usize>() -> [u8; N] {
    let mut bytes = random();
    secret(&mut bytes);
    bytes
}

const PLAIN: usize = 1000;

fn seal(aead: AeadAlgorithm) {
    let mut data = BytesMut::from(&marked::<PLAIN>()[..]);
    secret(&mut data);
    let nonce = vec![1; aead.nonce_size().expect("nonce")];
    let result = aead.encrypt_in_place(&AES256, &marked::<32>(), &nonce, b"header", &mut data);
    result.expect("encryption");
    tracked(&data);
}

fn open(aead: AeadAlgorithm, damaged: bool) {
    let mut key = random::<32>();
    let nonce = vec![1; aead.nonce_size().expect("nonce")];
    let mut data = BytesMut::from(&random::<PLAIN>()[..]);
    aead.encrypt_in_place(&AES256, &key, &nonce, b"header", &mut data)
        .expect("encryption");
    data[0] ^= u8::from(damaged);
    secret(&mut key);
    let result = aead.decrypt_in_place(&AES256, &key, &nonce, b"header", &mut data);
    tracked(&data);
    assert_eq!(result.is_err(), damaged);
}

fn wrap_key() {
    tracked(&aes_kw::wrap(&marked::<32>(), &marked::<32>()).expect("key wrap"));
}

fn unwrap_key() {
    let mut key = random::<32>();
    let wrapped = aes_kw::wrap(&key, &random::<32>()).expect("key wrap");
    secret(&mut key);
    tracked(&aes_kw::unwrap(&key, &wrapped).expect("key unwrap"));
}

fn hkdf() {
    let mut out = [0; 44];
    let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(Some(&[1; 32]), &marked::<32>());
    hkdf.expand(b"info", &mut out).expect("length");
    tracked(&out);
}

fn x25519() {
    let point = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(random()));
    let own = x25519_dalek::StaticSecret::from(marked());
    tracked(x25519_dalek::PublicKey::from(&own).as_bytes());
    tracked(own.diffie_hellman(&point).as_bytes());
}

fn x448() {
    let point = x448::PublicKey::from(&x448::StaticSecret::from(random::<56>()));
    let own = x448::StaticSecret::from(marked::<56>());
    tracked(x448::PublicKey::from(&own).as_bytes());
    tracked(own.diffie_hellman(&point).as_bytes());
}

fn ed25519() {
    tracked(
        &ed25519_dalek::SigningKey::from_bytes(&marked())
            .sign(b"digest")
            .to_bytes(),
    );
}

fn ed448() {
    let seed = ed448_goldilocks::EdwardsScalarBytes::from(marked::<57>());
    tracked(
        &ed448_goldilocks::SigningKey::from(seed)
            .sign(b"digest")
            .to_bytes(),
    );
}

// The parameter sets have no common trait for this in the public API.
macro_rules! ml_kem_cases {
    ($keygen:ident, $encaps:ident, $decaps:ident, $kem:ident) => {
        fn $keygen() {
            let (_, public) = $kem::from_seed(&marked::<64>().into());
            tracked(&public.to_bytes());
        }

        fn $encaps() {
            let (_, public) = $kem::from_seed(&random::<64>().into());
            let (ciphertext, _) = public.encapsulate_deterministic(&marked::<32>().into());
            tracked(&ciphertext);
        }

        fn $decaps(damaged: bool) {
            let mut seed = random::<64>();
            let (_, public) = $kem::from_seed(&seed.into());
            let (mut ciphertext, _) = public.encapsulate_deterministic(&random::<32>().into());
            ciphertext[0] ^= u8::from(damaged);
            secret(&mut seed);
            let (own, _) = $kem::from_seed(&seed.into());
            tracked(&own.decapsulate(&ciphertext));
        }
    };
}
ml_kem_cases!(keygen_768, encaps_768, decaps_768, MlKem768);
ml_kem_cases!(keygen_1024, encaps_1024, decaps_1024, MlKem1024);

macro_rules! ml_dsa_case {
    ($keygen:ident, $sign:ident, $set:ident) => {
        fn $keygen() {
            let key = ml_dsa::SigningKey::<$set>::from_seed(&marked::<32>().into());
            tracked(&key.expanded_key().verifying_key().encode());
        }

        fn $sign() {
            let key = ml_dsa::SigningKey::<$set>::from_seed(&marked::<32>().into());
            let signed = key
                .expanded_key()
                .sign_randomized(b"digest", &[], &mut getrandom::SysRng);
            tracked(&signed.expect("signature").encode());
        }
    };
}
ml_dsa_case!(keygen_dsa_65, ml_dsa_65, MlDsa65);
ml_dsa_case!(keygen_dsa_87, ml_dsa_87, MlDsa87);

/// Small memory; the shipped size runs in `run-kdf`.
fn argon2id() {
    let params = argon2::Params::new(64, 3, 1, Some(32)).expect("parameters");
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = [0; 32];
    argon
        .hash_password_into(&marked::<20>(), &[1; 32], &mut out)
        .expect("argon2");
    tracked(&out);
}

fn passphrase() {
    let mut text = String::from("correct h\u{f6}rse battery").into_bytes();
    secret(&mut text);
    let text = std::str::from_utf8(&text).expect("UTF-8");
    let passphrase = pqkeep_container::passphrase::Passphrase::new(text).expect("passphrase");
    tracked(passphrase.expose());
}
