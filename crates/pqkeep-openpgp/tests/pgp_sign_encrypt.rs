//! `pgp_encrypt_sign_file` (#619): the signature inside the message verifies in PQKeep and rPGP, names the recipients and
//! needs the same memory for every file size; a failure leaves no output.
#![allow(clippy::unwrap_used)]

#[path = "../../secretrun/tests/common/allocator.rs"]
mod allocator;
#[allow(dead_code)] // shared with `tests/pgp_validity.rs`, which uses the rest
mod pgp_fixture;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use pgp::composed::{ArmorOptions, Message, SignedSecretKey};
use pgp::packet::{Signature, SignatureType, SubpacketData};
use pgp::ser::Serialize;
use pgp::types::{Fingerprint, KeyDetails, Password, Timestamp};
use pqkeep_container::Error;
use pqkeep_container::crypto::KeyAlgorithm;
use pqkeep_container::envelope::{KeyFile, Metadata, UnlockedKey};
use pqkeep_container::passphrase::NewPassphrase;
use pqkeep_container::test_support::fixture::{min_params, new_passphrase};
use pqkeep_openpgp::{
    PGP_HYBRID, pgp_decrypt_file, pgp_decrypt_verify_file, pgp_encrypt_file, pgp_encrypt_sign_file,
};
use tempfile::{TempDir, tempdir};

/// More than the whole locked region.
const LARGE: usize = 9 * 1024 * 1024;

/// Recipient whose secret key rPGP can use in the test.
static RECIPIENT: LazyLock<SignedSecretKey> = LazyLock::new(pgp_fixture::key);

struct Key {
    unlocked: UnlockedKey,
    created: u32,
    certificate: PathBuf,
}

fn unlocked(algorithm: KeyAlgorithm) -> (UnlockedKey, u32) {
    let pass = new_passphrase();
    let meta = Metadata {
        name: "signer".into(),
        ..Metadata::default()
    };
    let file = KeyFile::generate(&pass, algorithm, &meta, &min_params()).unwrap();
    let created = pqkeep_openpgp::created_secs(file.created_utc()).unwrap();
    (file.unlock(pass.passphrase()).unwrap(), created)
}

fn key(dir: &Path, name: &str) -> Key {
    let (unlocked, created) = unlocked(PGP_HYBRID);
    let certificate = dir.join(name);
    pqkeep_openpgp::pgp_export(&unlocked, created, name, 730, &certificate).unwrap();
    Key {
        unlocked,
        created,
        certificate,
    }
}

/// Certificate file of [`RECIPIENT`].
fn recipient(dir: &Path) -> PathBuf {
    let path = dir.join("recipient.asc");
    let armored = RECIPIENT
        .to_public_key()
        .to_armored_string(ArmorOptions::default());
    fs::write(&path, armored.unwrap()).unwrap();
    path
}

fn source(dir: &TempDir, data: &[u8]) -> PathBuf {
    let path = dir.path().join("source");
    fs::write(&path, data).unwrap();
    path
}

/// Decrypts with rPGP, checks the signature with the primary key of `signer` and returns it with the data.
fn read_with_rpgp(message: &Path, signer: &Key) -> (Vec<u8>, Signature) {
    let certificate = pqkeep_openpgp::load_certificate(&signer.certificate).unwrap();
    let mut message = Message::from_file(message)
        .unwrap()
        .decrypt(&Password::empty(), &RECIPIENT)
        .unwrap();
    assert!(message.is_one_pass_signed());
    // RFC 9580, 5.9: the message does not reveal a file name or time.
    let header = message.literal_data_header().unwrap().unwrap();
    assert!(header.file_name().is_empty());
    assert_eq!(header.created().as_secs(), 0);
    let data = message.as_data_vec().unwrap();
    let signature = message.verify(&certificate.primary_key).unwrap().clone();
    (data, signature)
}

/// Recipients named in the hashed area.
fn intended(signature: &Signature) -> Vec<Fingerprint> {
    let config = signature.config().unwrap();
    assert_eq!(config.unhashed_subpackets, []);
    config
        .hashed_subpackets
        .iter()
        .filter_map(|subpacket| match &subpacket.data {
            SubpacketData::IntendedRecipientFingerprint(fingerprint) => Some(fingerprint.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn signed_messages_of_every_size_verify_only_with_the_right_certificate() {
    let dir = tempdir().unwrap();
    let (own, other) = (key(dir.path(), "own"), key(dir.path(), "other"));
    let path = |name: &str| dir.path().join(name);
    for size in [0, 1, 65_536, LARGE] {
        let data = vec![0x5a; size];
        let (source, message) = (source(&dir, &data), path("message"));
        let recipients = [own.certificate.as_path()];
        pgp_encrypt_sign_file(&source, &message, &recipients, &own.unlocked, own.created).unwrap();

        let verify = |message: &Path, certificate: &Path| {
            let out = path("out");
            let result =
                pgp_decrypt_verify_file(message, &out, &own.unlocked, own.created, certificate);
            assert_eq!(result.is_ok(), out.exists());
            result.inspect(|_| {
                assert!(fs::read(&out).unwrap() == data, "{size}");
                fs::remove_file(&out).unwrap();
            })
        };
        let expected =
            pqkeep_openpgp::pgp_key::fingerprint(&own.unlocked.public_key, own.created).unwrap();
        assert_eq!(verify(&message, &own.certificate), Ok(expected), "{size}");
        assert_eq!(
            verify(&message, &other.certificate),
            Err(Error::InvalidSignature)
        );

        // Without a certificate the signature is reported.
        let out = path("unverified");
        let report = pgp_decrypt_file(&message, &out, &own.unlocked, own.created).unwrap();
        assert!(report.unverified_signature);
        fs::remove_file(&out).unwrap();

        let mut changed = fs::read(&message).unwrap();
        let middle = changed.len() - 4000;
        changed[middle] ^= 1;
        fs::write(&message, changed).unwrap();
        assert_eq!(verify(&message, &own.certificate), Err(Error::Decrypt));
        fs::remove_file(&message).unwrap();
    }
}

#[test]
fn the_signature_follows_pgp_sign_and_names_the_recipients_in_the_hashed_area() {
    let dir = tempdir().unwrap();
    let own = key(dir.path(), "own");
    let (source, message) = (source(&dir, b"text\r\n"), dir.path().join("message"));
    let certificate = recipient(dir.path());
    let before = Timestamp::now();
    let recipients = [certificate.as_path(), own.certificate.as_path()];
    pgp_encrypt_sign_file(&source, &message, &recipients, &own.unlocked, own.created).unwrap();

    let (data, signature) = read_with_rpgp(&message, &own);
    assert_eq!(data, b"text\r\n");
    let own_fingerprint = pqkeep_openpgp::load_certificate(&own.certificate)
        .unwrap()
        .fingerprint();
    // Fingerprints of the certificates, not of the encryption subkeys.
    let expected = [RECIPIENT.fingerprint(), own_fingerprint.clone()];
    assert_eq!(intended(&signature), expected);
    assert_eq!(signature.issuer_fingerprint(), [&own_fingerprint]);
    // RFC 9580, 5.2.3.11 and 5.2.3.36: time and recipients are marked as critical.
    let critical = |signature: &Signature| -> Vec<bool> {
        let hashed = &signature.config().unwrap().hashed_subpackets;
        hashed.iter().map(|s| s.is_critical).collect()
    };
    assert_eq!(critical(&signature), [false, true, true, true]);
    let made = signature.created().unwrap();
    assert!((before..=Timestamp::now()).contains(&made));

    // The same version, type and algorithms as a detached signature.
    let detached = dir.path().join("detached");
    pqkeep_openpgp::pgp_sign_file(&source, &detached, &own.unlocked, own.created).unwrap();
    let detached = fs::read(&detached).unwrap();
    let (detached, _) = {
        use pgp::composed::{Deserializable, DetachedSignature};
        DetachedSignature::from_armor_single(&detached[..]).unwrap()
    };
    let kind = |signature: &Signature| {
        let config = signature.config().unwrap();
        (
            signature.version(),
            config.typ,
            config.pub_alg,
            config.hash_alg,
        )
    };
    assert_eq!(kind(&signature), kind(&detached.signature));
    assert_eq!(kind(&signature).1, SignatureType::Binary);
    assert_eq!(critical(&detached.signature), [false, true]);
    assert_eq!(intended(&detached.signature), []);
}

/// What PQKeep writes for the largest number of recipients is within its own limits for signatures.
#[test]
fn sixty_four_recipients_are_named_and_the_signature_still_verifies() {
    let dir = tempdir().unwrap();
    let own = key(dir.path(), "own");
    let message = dir.path().join("message");
    let source = source(&dir, &vec![7; LARGE]);
    let certificate = recipient(dir.path());
    let mut recipients = vec![certificate.as_path(); 63];
    recipients.push(&own.certificate);
    pgp_encrypt_sign_file(&source, &message, &recipients, &own.unlocked, own.created).unwrap();

    let out = dir.path().join("out");
    pgp_decrypt_verify_file(&message, &out, &own.unlocked, own.created, &own.certificate).unwrap();
    let (_, signature) = read_with_rpgp(&message, &own);
    assert_eq!(intended(&signature).len(), 64);
    let size = signature.to_bytes().unwrap().len();
    assert!(size <= 8191, "{size}");

    recipients.push(&own.certificate);
    let none = dir.path().join("none");
    assert_eq!(
        pgp_encrypt_sign_file(&source, &none, &recipients, &own.unlocked, own.created),
        Err(Error::InvalidInput {
            field: "recipients"
        })
    );
    assert!(!none.exists());
}

/// A key that cannot sign: an error and no output, not an unsigned message.
#[test]
fn without_a_signature_there_is_no_output() {
    let dir = tempdir().unwrap();
    let own = key(dir.path(), "own");
    let (source, out) = (source(&dir, b"text"), dir.path().join("out"));
    let recipients = [own.certificate.as_path()];
    let files = || fs::read_dir(dir.path()).unwrap().count();
    let before = files();

    let (mut other, created) = unlocked(KeyAlgorithm::new("OTHER", 32, 32, |_| Ok(vec![1; 32])));
    assert_eq!(
        pgp_encrypt_sign_file(&source, &out, &recipients, &other, created),
        Err(Error::InvalidInput { field: "key" })
    );
    // Right type, unusable material: fails while signing is prepared.
    other.algorithm = PGP_HYBRID;
    assert_eq!(
        pgp_encrypt_sign_file(&source, &out, &recipients, &other, created),
        Err(Error::Crypto)
    );
    assert_eq!(files(), before);
    // Control: the same call without a signature works.
    pgp_encrypt_file(&source, &out, &recipients).unwrap();
    assert_eq!(files(), before + 1);
}
