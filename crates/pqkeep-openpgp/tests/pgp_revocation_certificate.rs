//! Certificates that consist of the primary key and its revocation (#650; RFC 9580, 10.1.2), and revocations the key
//! did not make. rPGP builds them at runtime.
#![allow(clippy::unwrap_used)]

#[path = "../../secretrun/tests/common/allocator.rs"]
mod allocator;

use std::fs;

use pgp::composed::{
    ArmorOptions, Deserializable, DetachedSignature, SignedKeyDetails, SignedPublicKey,
    SignedSecretKey,
};
use pgp::packet::{RevocationCode, Signature, SignatureType, Subpacket, SubpacketData};
use pgp::types::{KeyDetails, Password};
use pqkeep_container::{Error, Result};

#[allow(dead_code)] // shared with `pgp_validity.rs`, which uses the rest
mod pgp_fixture;
use pgp_fixture::{ago, config, key, reason, revoked};

const DATA: &[u8] = b"signed or encrypted\n";

type Verify = fn(&std::path::Path, &std::path::Path, &std::path::Path) -> Result<String>;

fn refused(field: &'static str) -> Error {
    Error::InvalidInput { field }
}

/// Encrypts to `public` and verifies a signature that `key` made 50 days ago, without and with `--strict`.
fn verdicts(key: &SignedSecretKey, public: &SignedPublicKey) -> [Option<Error>; 3] {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    fs::write(path("data"), DATA).unwrap();
    let armored = public.to_armored_string(ArmorOptions::default()).unwrap();
    fs::write(path("cert"), armored).unwrap();
    let encrypted = pqkeep_openpgp::pgp_encrypt_file(&path("data"), &path("out"), &[&path("cert")]);
    assert_eq!(path("out").exists(), encrypted.is_ok());

    let primary = &key.primary_key;
    let signature = config(primary, SignatureType::Binary, ago(50), vec![])
        .sign(primary, &Password::empty(), DATA)
        .unwrap();
    let armored = DetachedSignature::new(signature)
        .to_armored_string(ArmorOptions::default())
        .unwrap();
    fs::write(path("sig"), armored).unwrap();
    let verify = |f: Verify| f(&path("data"), &path("sig"), &path("cert")).err();
    [
        encrypted.err(),
        verify(pqkeep_openpgp::pgp_verify_file),
        verify(pqkeep_openpgp::pgp_verify_file_strict),
    ]
}

/// Only the primary key and its revocations.
fn alone(public: &SignedPublicKey) -> SignedPublicKey {
    let revocations = public.details.revocation_signatures.clone();
    let details = SignedKeyDetails::new(revocations, vec![], vec![], vec![]);
    SignedPublicKey::new(public.primary_key.clone(), details, vec![])
}

#[test]
fn a_revocation_without_a_direct_key_signature_means_revoked_for_every_reason() {
    let key = key();
    for code in [
        Some(RevocationCode::KeyCompromised),
        Some(RevocationCode::KeySuperseded),
        Some(RevocationCode::KeyRetired),
        None,
    ] {
        let public = alone(&revoked(&key, ago(10), code));
        // Without a Direct Key signature no older signature counts either (RFC 9580, 5.2.3.10).
        assert_eq!(
            verdicts(&key, &public),
            [
                Some(refused("certificate_revoked")),
                Some(refused("signer_revoked")),
                Some(refused("signer_revoked")),
            ],
            "{code:?}"
        );
    }
}

/// Revocations of `key` that it did not sign: by another key under its own name, by another key in the name
/// of `key`, and a genuine one with a changed reason.
fn forgeries(key: &SignedSecretKey) -> Vec<(&'static str, Signature)> {
    let other = pgp_fixture::key();
    let code = || reason(Some(RevocationCode::KeyCompromised));
    let foreign = |issuer: pgp::types::Fingerprint| {
        let signer = &other.primary_key;
        let mut config = config(signer, SignatureType::KeyRevocation, ago(60), code());
        for subpacket in &mut config.hashed_subpackets {
            if matches!(subpacket.data, SubpacketData::IssuerFingerprint(_)) {
                let issuer = SubpacketData::IssuerFingerprint(issuer.clone());
                *subpacket = Subpacket::regular(issuer).unwrap();
            }
        }
        config
            .sign_key(signer, &Password::empty(), key.primary_key.public_key())
            .unwrap()
    };
    let genuine = revoked(key, ago(60), Some(RevocationCode::KeyRetired));
    let genuine = &genuine.details.revocation_signatures[0];
    let mut changed = genuine.config().unwrap().clone();
    let last = changed.hashed_subpackets.last_mut().unwrap();
    *last = Subpacket::regular(code().remove(0)).unwrap();
    let changed = Signature::from_config(
        changed,
        genuine.signed_hash_value().unwrap(),
        genuine.signature().unwrap().clone(),
    )
    .unwrap();
    vec![
        ("foreign", foreign(other.fingerprint())),
        ("in the name of the key", foreign(key.fingerprint())),
        ("changed reason", changed),
    ]
}

#[test]
fn a_revocation_the_key_did_not_make_has_no_effect() {
    let key = key();
    let genuine = revoked(&key, ago(60), Some(RevocationCode::KeyCompromised));
    let revoked_verdicts = [
        Some(refused("certificate_revoked")),
        Some(refused("signer_revoked")),
        Some(refused("signer_revoked")),
    ];
    assert_eq!(verdicts(&key, &genuine), revoked_verdicts, "control");
    for (name, forged) in forgeries(&key) {
        let mut public = genuine.clone();
        public.details.revocation_signatures = vec![forged.clone()];
        assert_eq!(verdicts(&key, &public), [None, None, None], "{name}");
        // Nor does it make a certificate, or say that the key is revoked.
        let invalid = || Some(refused("openpgp"));
        let expected = [invalid(), invalid(), invalid()];
        assert_eq!(verdicts(&key, &alone(&public)), expected, "{name}");
        // It does not hide a genuine one either.
        public = genuine.clone();
        public.details.revocation_signatures.insert(0, forged);
        assert_eq!(verdicts(&key, &public), revoked_verdicts, "{name}");
        assert_eq!(verdicts(&key, &alone(&public)), revoked_verdicts, "{name}");
    }
}

/// Also not if the file contains a genuine one too: only that one is added.
#[test]
fn a_revocation_the_key_did_not_make_is_never_added() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    let write = |name: &str, public: &SignedPublicKey| {
        let armored = public.to_armored_string(ArmorOptions::default()).unwrap();
        fs::write(path(name), armored).unwrap();
    };
    let add = |target: &str| {
        pqkeep_openpgp::pgp_add_revocation(&path("cert"), &path("source"), &path(target))
    };
    let key = key();
    let genuine = revoked(&key, ago(60), Some(RevocationCode::KeyRetired));
    let mut certificate = genuine.clone();
    certificate.details.revocation_signatures.clear();
    write("cert", &certificate);
    for (index, (name, forged)) in forgeries(&key).into_iter().enumerate() {
        let mut source = certificate.clone();
        source.details.revocation_signatures = vec![forged.clone()];
        write("source", &source);
        assert_eq!(add("out"), Err(refused("revocation_missing")), "{name}");
        write("source", &alone(&source));
        assert_eq!(add("out"), Err(refused("openpgp")), "{name}");
        assert!(!path("out").exists(), "{name}");

        source = genuine.clone();
        source.details.revocation_signatures.insert(0, forged);
        write("source", &source);
        let target = index.to_string();
        add(&target).unwrap();
        let (result, _) = SignedPublicKey::from_armor_file(path(&target)).unwrap();
        assert_eq!(result, genuine, "{name}");
    }
}
