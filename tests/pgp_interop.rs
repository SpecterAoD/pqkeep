//! DE: `OpenPGP` nach RFC 9980 mit PQKeep-Schlüsselcontainer (#479).
//! EN: RFC 9980 `OpenPGP` with the PQKeep key container (#479).
#![allow(clippy::unwrap_used)]

#[path = "common/allocator.rs"]
mod allocator;

use std::fs;
use std::path::{Path, PathBuf};

use pqkeep::Error;
use pqkeep::crypto::kdf;
use pqkeep::envelope::{self, KeyFile, Metadata, Overwrite, UnlockedKey};
use pqkeep::passphrase::Passphrase;
use pqkeep::security::generator;
use tempfile::tempdir;

struct Key {
    unlocked: UnlockedKey,
    created: u32,
    certificate: PathBuf,
}

fn key(dir: &Path, name: &str) -> Key {
    let pass = generator::generate(&generator::Options::default()).unwrap();
    let params = kdf::KdfParams {
        memory_kib: kdf::MIN_MEMORY_KIB,
        iterations: kdf::MIN_ITERATIONS,
        parallelism: 1,
    };
    let meta = Metadata {
        name: format!("{name} <{name}@example.org>"),
        organization: None,
        company: None,
        department: None,
        account_type: None,
    };
    let file = KeyFile::generate(&pass, pqkeep::PGP_HYBRID, &meta, &params).unwrap();
    let path = dir.join(format!("{name}.key.json"));
    envelope::save(&file, &path, Overwrite::No).unwrap();
    let (loaded, _) = envelope::load(&path, &pqkeep::KEY_ALGORITHMS).unwrap();
    let created = pqkeep::openpgp::created_secs(loaded.created_utc()).unwrap();
    let unlocked = loaded
        .unlock(&Passphrase::new(pass.as_ref().expose_str()).unwrap())
        .unwrap();
    let certificate = dir.join(format!("{name}.asc"));
    pqkeep::openpgp::pgp_export(&unlocked, created, &meta.name, &certificate).unwrap();
    Key {
        unlocked,
        created,
        certificate,
    }
}

#[test]
fn round_trip_through_the_key_container_and_failures_are_exit_3() {
    let dir = tempdir().unwrap();
    let own = key(dir.path(), "own");
    let other = key(dir.path(), "other");
    for len in [0usize, 1, 65_536, 200_000] {
        let plain = dir.path().join(format!("plain-{len}"));
        let encrypted = dir.path().join(format!("enc-{len}.pgp"));
        let restored = dir.path().join(format!("restored-{len}"));
        let failed = dir.path().join(format!("failed-{len}"));
        fs::write(&plain, vec![0x5a; len]).unwrap();
        pqkeep::openpgp::pgp_encrypt_file(&plain, &encrypted, &[&own.certificate]).unwrap();
        pqkeep::openpgp::pgp_decrypt_file(&encrypted, &restored, &own.unlocked, own.created)
            .unwrap();
        assert_eq!(fs::read(&restored).unwrap(), fs::read(&plain).unwrap());
        assert_eq!(
            pqkeep::openpgp::pgp_decrypt_file(&encrypted, &failed, &other.unlocked, other.created),
            Err(Error::Decrypt)
        );
        let mut data = fs::read(&encrypted).unwrap();
        let last = data.len() - 1;
        data[last] ^= 1;
        fs::write(&encrypted, &data).unwrap();
        assert_eq!(
            pqkeep::openpgp::pgp_decrypt_file(&encrypted, &failed, &own.unlocked, own.created),
            Err(Error::Decrypt)
        );
        assert!(!failed.exists());
    }
}

#[test]
fn detached_signatures_verify_and_tampering_is_detected() {
    let dir = tempdir().unwrap();
    let own = key(dir.path(), "signer");
    let other = key(dir.path(), "other");
    let data = dir.path().join("contract.txt");
    let sig = dir.path().join("contract.txt.asc");
    fs::write(&data, b"agreed").unwrap();
    pqkeep::openpgp::pgp_sign_file(&data, &sig, &own.unlocked, own.created).unwrap();
    assert!(pqkeep::openpgp::pgp_verify_file(&data, &sig, &own.certificate).is_ok());
    assert_eq!(
        pqkeep::openpgp::pgp_verify_file(&data, &sig, &other.certificate),
        Err(Error::InvalidSignature)
    );
    fs::write(&data, b"changed").unwrap();
    assert_eq!(
        pqkeep::openpgp::pgp_verify_file(&data, &sig, &own.certificate),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn classic_certificates_are_refused_before_use() {
    use pgp::composed::{KeyType, SecretKeyParamsBuilder};
    use pgp::types::KeyVersion;
    let dir = tempdir().unwrap();
    let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
    let classic = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::Ed25519)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("classic <c@example.org>".into())
        .build()
        .unwrap()
        .generate(&mut rng)
        .unwrap();
    let path = dir.path().join("classic.asc");
    let armored = classic
        .to_public_key()
        .to_armored_string(pgp::composed::ArmorOptions::default())
        .unwrap();
    fs::write(&path, armored).unwrap();
    assert_eq!(
        pqkeep::openpgp::load_certificate(&path).err(),
        Some(Error::Unsupported)
    );
    let plain = dir.path().join("plain");
    fs::write(&plain, b"x").unwrap();
    let target = dir.path().join("out.pgp");
    assert_eq!(
        pqkeep::openpgp::pgp_encrypt_file(&plain, &target, &[&path]),
        Err(Error::Unsupported)
    );
    assert!(!target.exists());
}

/// DE: Zertifikat + abgetrennte Signatur eines rPGP-Schlüssels, dessen Primärschlüssel signiert.
/// EN: Certificate + detached signature of an rPGP key whose primary key signs.
fn primary_signature(dir: &Path, can_sign: bool) -> (PathBuf, PathBuf, PathBuf) {
    use pgp::composed::{
        ArmorOptions, DetachedSignature, EncryptionCaps, KeyType, SecretKeyParamsBuilder,
        SubkeyParamsBuilder,
    };
    use pgp::crypto::hash::HashAlgorithm;
    use pgp::types::{KeyVersion, Password};
    let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
    let subkey = SubkeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::MlKem768X25519)
        .can_encrypt(EncryptionCaps::All)
        .build()
        .unwrap();
    let key = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::MlDsa65Ed25519)
        .can_certify(true)
        .can_sign(can_sign)
        .primary_user_id("T <t@example.org>".into())
        .subkey(subkey)
        .build()
        .unwrap()
        .generate(&mut rng)
        .unwrap();
    let (data, cert, sig) = (dir.join("data"), dir.join("t.asc"), dir.join("data.asc"));
    fs::write(&data, b"signed by the primary key\n").unwrap();
    let public = key
        .to_public_key()
        .to_armored_string(ArmorOptions::default());
    fs::write(&cert, public.unwrap()).unwrap();
    let signature = DetachedSignature::sign_binary_data(
        &mut rng,
        &key.primary_key,
        &Password::empty(),
        HashAlgorithm::Sha3_512,
        &b"signed by the primary key\n"[..],
    )
    .unwrap();
    let armored = signature.to_armored_string(ArmorOptions::default());
    fs::write(&sig, armored.unwrap()).unwrap();
    (data, sig, cert)
}

/// DE: Ein Primärschlüssel ohne Signier-Flag (nur Zertifizierung) gilt nicht für Datensignaturen (RFC 9580).
/// EN: A primary key without the sign flag (certification only) is not valid for data signatures (RFC 9580).
#[test]
fn a_certification_only_primary_key_is_not_accepted_for_data_signatures() {
    let dir = tempdir().unwrap();
    let (data, sig, cert) = primary_signature(dir.path(), true);
    assert!(
        pqkeep::openpgp::pgp_verify_file(&data, &sig, &cert).is_ok(),
        "control"
    );
    let (data, sig, cert) = primary_signature(dir.path(), false);
    assert_eq!(
        pqkeep::openpgp::pgp_verify_file(&data, &sig, &cert),
        Err(Error::InvalidSignature)
    );
}
