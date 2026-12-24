//! DE: Auswahl der `OpenPGP`-Unterschlüssel (#479, Mutationslauf PR #498): Signieren nur mit Signier-Flag und
//! ohne Widerruf, Verschlüsseln nur an nicht widerrufene Verschlüsselungs-Unterschlüssel. Schlüssel und Widerrufe
//! baut rPGP zur Laufzeit (ohne externes Werkzeug).
//! EN: `OpenPGP` subkey selection (#479, mutation run PR #498): signing only with the sign flag and no revocation,
//! encryption only to non-revoked encryption subkeys. rPGP builds keys and revocations at runtime.
#![allow(clippy::unwrap_used)]

#[path = "../../pqkeep-container/tests/common/allocator.rs"]
mod allocator;

use std::fs;
use std::path::{Path, PathBuf};

use pgp::composed::{
    ArmorOptions, DetachedSignature, EncryptionCaps, KeyType, SecretKeyParamsBuilder,
    SignedPublicKey, SignedSecretKey, SubkeyParams, SubkeyParamsBuilder,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{SignatureConfig, SignatureType, Subpacket, SubpacketData};
use pgp::types::{KeyDetails, KeyVersion, Password, Timestamp};
use pqkeep_container::Error;

const DATA: &[u8] = b"signed by a subkey\n";

fn rng() -> rand::rand_core::UnwrapErr<rand::rngs::SysRng> {
    rand::rand_core::UnwrapErr(rand::rngs::SysRng)
}

fn sub(key_type: KeyType, sign: bool, auth: bool, encrypt: EncryptionCaps) -> SubkeyParams {
    SubkeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(key_type)
        .can_sign(sign)
        .can_authenticate(auth)
        .can_encrypt(encrypt)
        .build()
        .unwrap()
}

fn signing() -> SubkeyParams {
    sub(KeyType::MlDsa65Ed25519, true, false, EncryptionCaps::None)
}

fn encryption(caps: EncryptionCaps) -> SubkeyParams {
    sub(KeyType::MlKem768X25519, false, false, caps)
}

/// DE/EN: Primärschlüssel nur zur Zertifizierung, dazu die Unterschlüssel / certification-only primary.
fn key(subkeys: Vec<SubkeyParams>) -> SignedSecretKey {
    SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::MlDsa65Ed25519)
        .can_certify(true)
        .primary_user_id("S <s@example.org>".into())
        .subkeys(subkeys)
        .build()
        .unwrap()
        .generate(&mut rng())
        .unwrap()
}

/// DE/EN: Widerruf des Unterschlüssels `index` durch den Primärschlüssel / revoke subkey `index`.
fn revoke(key: &SignedSecretKey, public: &mut SignedPublicKey, index: usize) {
    let primary = &key.primary_key;
    let mut config =
        SignatureConfig::from_key(&mut rng(), primary, SignatureType::SubkeyRevocation).unwrap();
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
    ];
    let subkey = &public.public_subkeys[index].key;
    let revocation = config
        .sign_subkey_binding(primary, primary.public_key(), &Password::empty(), subkey)
        .unwrap();
    public.public_subkeys[index].signatures.push(revocation);
}

fn write_cert(dir: &Path, public: &SignedPublicKey) -> PathBuf {
    let path = dir.join("cert.asc");
    fs::write(
        &path,
        public.to_armored_string(ArmorOptions::default()).unwrap(),
    )
    .unwrap();
    path
}

/// DE: Signatur mit Unterschlüssel `index` gegen ein Zertifikat prüfen. EN: Verify a signature by subkey `index`.
fn verify(
    key: &SignedSecretKey,
    public: &SignedPublicKey,
    index: usize,
) -> pqkeep_container::Result<String> {
    let dir = tempfile::tempdir().unwrap();
    let (data, sig) = (dir.path().join("data"), dir.path().join("data.asc"));
    fs::write(&data, DATA).unwrap();
    let signature = DetachedSignature::sign_binary_data(
        &mut rng(),
        &key.secret_subkeys[index].key,
        &Password::empty(),
        HashAlgorithm::Sha3_512,
        DATA,
    )
    .unwrap();
    fs::write(
        &sig,
        signature
            .to_armored_string(ArmorOptions::default())
            .unwrap(),
    )
    .unwrap();
    pqkeep_openpgp::pgp_verify_file(&data, &sig, &write_cert(dir.path(), public))
}

#[test]
fn each_usable_signing_subkey_is_found_by_its_fingerprint() {
    let key = key(vec![signing(), signing(), encryption(EncryptionCaps::All)]);
    let public = key.to_public_key();
    assert!(verify(&key, &public, 0).is_ok(), "first signing subkey");
    assert!(verify(&key, &public, 1).is_ok(), "second signing subkey");
}

#[test]
fn revoked_or_authentication_only_subkeys_do_not_sign() {
    let signer = key(vec![signing(), encryption(EncryptionCaps::All)]);
    let mut public = signer.to_public_key();
    revoke(&signer, &mut public, 0);
    assert_eq!(
        verify(&signer, &public, 0),
        Err(Error::InvalidInput {
            field: "signer_revoked"
        }),
        "revoked"
    );
    let auth = key(vec![
        sub(KeyType::MlDsa65Ed25519, false, true, EncryptionCaps::None),
        encryption(EncryptionCaps::All),
    ]);
    let public = auth.to_public_key();
    assert_eq!(
        verify(&auth, &public, 0),
        Err(Error::InvalidSignature),
        "authentication only"
    );
}

/// DE: Widerrufener Verschlüsselungs-Unterschlüssel vor seinem Nachfolger (nur Kommunikation): verschlüsselt
/// wird an den Nachfolger; ohne nutzbaren Unterschlüssel gar nicht.
/// EN: Revoked encryption subkey before its replacement (communication only): the replacement is used; with no
/// usable subkey nothing is encrypted.
#[test]
fn encryption_skips_revoked_subkeys_and_accepts_either_encryption_flag() {
    let key = key(vec![
        encryption(EncryptionCaps::All),
        encryption(EncryptionCaps::Communication),
    ]);
    let mut public = key.to_public_key();
    revoke(&key, &mut public, 0);
    let dir = tempfile::tempdir().unwrap();
    let (plain, out) = (dir.path().join("plain"), dir.path().join("out.pgp"));
    fs::write(&plain, DATA).unwrap();
    let cert = write_cert(dir.path(), &public);
    pqkeep_openpgp::pgp_encrypt_file(&plain, &out, &[&cert]).unwrap();
    let message = fs::read(&out).unwrap();
    let contains = |fp: &[u8]| message.windows(fp.len()).any(|w| w == fp);
    assert!(
        contains(public.public_subkeys[1].key.fingerprint().as_bytes()),
        "replacement used"
    );
    assert!(
        !contains(public.public_subkeys[0].key.fingerprint().as_bytes()),
        "revoked not used"
    );
    revoke(&key, &mut public, 1);
    let cert = write_cert(dir.path(), &public);
    let none = dir.path().join("none.pgp");
    assert_eq!(
        pqkeep_openpgp::pgp_encrypt_file(&plain, &none, &[&cert]),
        Err(Error::InvalidInput {
            field: "certificate_revoked"
        })
    );
    assert!(!none.exists());
}
