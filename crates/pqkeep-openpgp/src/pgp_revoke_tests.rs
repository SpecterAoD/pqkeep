//! Revocation certificates made by PQKeep (#650).
#![allow(clippy::unwrap_used, clippy::panic)]

use std::fs;

use pgp::packet::{RevocationCode, SignatureType, SubpacketType};
use pgp::types::{KeyDetails, Timestamp};
use pqkeep_container::crypto::KeyAlgorithm;
use pqkeep_container::{Error, Result};

use super::pgp_cert::load_certificate;
use super::pgp_io_tests::pgp_key;
use super::pgp_key::{PGP_HYBRID, PGP_HYBRID_LEVEL5, signed_key};
use super::pgp_revoke::{RevocationReason, pgp_revoke, revocation_certificate};
use super::{
    pgp_add_revocation, pgp_decrypt_verify_file, pgp_encrypt_file, pgp_encrypt_sign_file,
    pgp_export, pgp_sign_file, pgp_verify_file, pgp_verify_file_strict,
};

const REASONS: [(RevocationReason, RevocationCode); 3] = [
    (
        RevocationReason::Compromised,
        RevocationCode::KeyCompromised,
    ),
    (RevocationReason::Superseded, RevocationCode::KeySuperseded),
    (RevocationReason::Retired, RevocationCode::KeyRetired),
];
const LEVELS: [KeyAlgorithm; 2] = [PGP_HYBRID, PGP_HYBRID_LEVEL5];

fn refused(field: &'static str) -> Error {
    Error::InvalidInput { field }
}

fn material(algorithm: KeyAlgorithm) -> pqkeep_container::crypto::SecretBytes {
    let mut seed = vec![0; algorithm.secret_len()];
    pqkeep_container::crypto::rng::fill(&mut seed).unwrap();
    pqkeep_container::crypto::SecretBytes::from_slice(&seed).unwrap()
}

/// RFC 9580: 10.1.2 (packets), 5.2.3.11 (time critical), 5.2.3.31 (reason), 5.2.3.35 (issuer), 6.1 (no checksum).
#[test]
fn the_certificate_is_the_primary_key_and_one_revocation_with_the_reason() {
    let dir = tempfile::tempdir().unwrap();
    let (key, created) = pgp_key(dir.path());
    let secret = signed_key(key.secret().expose(), created, "x", None).unwrap();
    for (index, (reason, code)) in REASONS.into_iter().enumerate() {
        let path = dir.path().join(index.to_string());
        let before = Timestamp::now();
        pgp_revoke(&key, created, reason, &path).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n"));
        assert!(text.ends_with("-----END PGP PUBLIC KEY BLOCK-----\n"));
        assert!(!text.lines().any(|line| line.starts_with('=')));

        let certificate = load_certificate(&path).unwrap();
        assert_eq!(&certificate.primary_key, secret.primary_key.public_key());
        let details = &certificate.details;
        assert!(details.direct_signatures.is_empty() && details.users.is_empty());
        assert_eq!(certificate.public_subkeys.len(), 0);
        let [revocation] = &details.revocation_signatures[..] else {
            panic!("one revocation")
        };
        assert_eq!(revocation.typ(), Some(SignatureType::KeyRevocation));
        assert_eq!(revocation.revocation_reason_code(), Some(&code));
        assert_eq!(
            revocation.issuer_fingerprint(),
            [&certificate.fingerprint()]
        );
        assert!((before..=Timestamp::now()).contains(&revocation.created().unwrap()));
        let config = revocation.config().unwrap();
        let hashed = config.hashed_subpackets.iter();
        assert_eq!(
            hashed.map(|s| (s.typ(), s.is_critical)).collect::<Vec<_>>(),
            [
                (SubpacketType::SignatureCreationTime, true),
                (SubpacketType::IssuerFingerprint, false),
                (SubpacketType::RevocationReason, false),
            ]
        );
        assert_eq!(config.unhashed_subpackets.len(), 0);
    }
}

#[test]
fn both_levels_sign_and_measured_demand_fits_the_sizes() {
    use pqkeep_container::crypto::guarded::FORMAT;
    use secretrun::{Public, measure};
    for algorithm in LEVELS {
        let secret = material(algorithm);
        let (Public(done), usage) = measure(FORMAT, &secret, |secret| {
            Public(signed_key(secret.expose(), 1, "x", None).is_ok_and(|key| {
                let reason = RevocationReason::Compromised;
                revocation_certificate(&key.primary_key, reason, Timestamp::now()).is_ok()
            }))
        })
        .unwrap();
        println!("{algorithm:?}: {usage:?}");
        assert!(done && usage.heap_bytes > 0);
        assert!(usage.heap_bytes * 2 <= FORMAT.heap_kib * 1024, "{usage:?}");
    }
}

#[test]
fn wrong_times_and_existing_targets_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("revocation");
    let (key, created) = pgp_key(dir.path());
    let reason = RevocationReason::Retired;
    let later = Timestamp::now().as_secs() + 3600;
    let result = pgp_revoke(&key, later, reason, &path);
    assert_eq!(result, Err(refused("revocation_time")));
    assert!(!path.exists());

    fs::write(&path, b"existing").unwrap();
    assert!(pgp_revoke(&key, created, reason, &path).is_err());
    assert_eq!(fs::read(&path).unwrap(), b"existing");
}

#[test]
fn the_reason_decides_about_older_signatures_once_the_certificate_contains_the_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    let (key, created) = pgp_key(dir.path());
    // Backdated, so that signature, revocation and later signature have different times.
    let created = created - 1000;
    fs::write(path("data"), b"text").unwrap();
    pgp_export(&key, created, "x", 1, &path("cert")).unwrap();
    pgp_sign_file(&path("data"), &path("old"), &key, created).unwrap();
    let own = pgp_verify_file(&path("data"), &path("old"), &path("cert")).unwrap();
    pgp_encrypt_sign_file(
        &path("data"),
        &path("message"),
        &[&path("cert")],
        &key,
        created,
    )
    .unwrap();
    std::thread::sleep(std::time::Duration::from_secs(2));
    for (reason, code) in REASONS {
        let name = format!("{code:?}");
        pgp_revoke(&key, created, reason, &path(&name)).unwrap();
        let full = format!("{name}-full");
        let added = pgp_add_revocation(&path("cert"), &path(&name), &path(&full)).unwrap();
        assert_eq!(added, own, "{name}");
        let new = format!("{name}-new");
        pgp_sign_file(&path("data"), &path(&new), &key, created).unwrap();
        let verify = |signature: &str, certificate: &str| -> [Result<String>; 2] {
            [pgp_verify_file, pgp_verify_file_strict]
                .map(|f| f(&path("data"), &path(signature), &path(certificate)))
        };
        let revoked = || Err(refused("signer_revoked"));
        let [old, old_strict] = verify("old", &full);
        assert_eq!(
            old.is_ok(),
            reason != RevocationReason::Compromised,
            "{name}"
        );
        assert_eq!(old_strict, revoked(), "{name}");
        assert_eq!(verify(&new, &full), [revoked(), revoked()], "{name}");
        // The revocation alone.
        assert_eq!(verify("old", &name), [revoked(), revoked()], "{name}");
        let out = path("out");
        let result = pgp_decrypt_verify_file(&path("message"), &out, &key, created, &path(&name));
        assert_eq!(result, revoked(), "{name}");
        for certificate in [&full, &name] {
            let result = pgp_encrypt_file(&path("data"), &out, &[&path(certificate)]);
            assert_eq!(result, Err(refused("certificate_revoked")), "{name}");
        }
        assert!(!out.exists(), "{name}");
    }
}

/// Everything else of the certificate stays; adding the same revocation again changes nothing.
#[test]
fn adding_a_revocation_keeps_the_certificate_and_the_input_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    let (key, created) = pgp_key(dir.path());
    pgp_export(&key, created, "x", 1, &path("cert")).unwrap();
    for (name, reason) in [
        ("one", RevocationReason::Retired),
        ("two", RevocationReason::Compromised),
    ] {
        pgp_revoke(&key, created, reason, &path(name)).unwrap();
    }
    let inputs = || ["cert", "one", "two"].map(|name| fs::read(path(name)).unwrap());
    let before = inputs();
    let add = |cert: &str, revocation: &str, out: &str| {
        pgp_add_revocation(&path(cert), &path(revocation), &path(out)).unwrap();
        load_certificate(&path(out)).unwrap()
    };
    let mut expected = load_certificate(&path("cert")).unwrap();
    let revocation = |name: &str| {
        let revocations = load_certificate(&path(name)).unwrap().details;
        revocations.revocation_signatures[0].clone()
    };
    expected.details.revocation_signatures = vec![revocation("one")];
    assert_eq!(add("cert", "one", "first"), expected);
    assert_eq!(add("first", "one", "again"), expected);
    // The source may also be a complete certificate; the first revocation stays.
    add("cert", "two", "other");
    expected
        .details
        .revocation_signatures
        .push(revocation("two"));
    assert_eq!(add("first", "other", "both"), expected);
    assert_eq!(inputs(), before);
}

#[test]
fn nothing_is_written_without_a_revocation_of_this_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    let (key, created) = pgp_key(dir.path());
    let second = tempfile::tempdir().unwrap();
    let (other, other_created) = pgp_key(second.path());
    let reason = RevocationReason::Compromised;
    pgp_export(&key, created, "x", 1, &path("cert")).unwrap();
    pgp_revoke(&key, created, reason, &path("good")).unwrap();
    pgp_revoke(&other, other_created, reason, &path("other")).unwrap();
    let good = super::dearmor(&fs::read(path("good")).unwrap()).unwrap();
    let mut damaged = good.clone();
    *damaged.last_mut().unwrap() ^= 1;
    fs::write(path("damaged"), damaged).unwrap();
    fs::write(path("short"), &good[..good.len() - 1]).unwrap();
    fs::write(path("text"), b"no certificate").unwrap();
    for (certificate, revocation, field) in [
        ("cert", "other", "revocation_key"),
        ("other", "good", "revocation_key"),
        ("cert", "cert", "revocation_missing"),
        ("good", "cert", "revocation_missing"),
        ("cert", "damaged", "openpgp"),
        ("cert", "short", "openpgp"),
        ("cert", "text", "armor"),
        ("text", "good", "armor"),
    ] {
        let result = pgp_add_revocation(&path(certificate), &path(revocation), &path("out"));
        assert_eq!(result, Err(refused(field)), "{certificate} {revocation}");
        assert!(!path("out").exists(), "{certificate} {revocation}");
    }
    fs::write(path("out"), b"existing").unwrap();
    assert!(pgp_add_revocation(&path("cert"), &path("good"), &path("out")).is_err());
    assert_eq!(fs::read(path("out")).unwrap(), b"existing");
}
