//! Expiry date of exported certificates (#649).
#![allow(clippy::unwrap_used)]

use std::fs;
use std::num::NonZero;
use std::path::Path;
use std::thread::sleep;
use std::time::Duration;

use pgp::packet::{Signature, SubpacketData};
use pgp::types::Timestamp;
use pqkeep_container::Error;

use super::pgp_cert::{ARMOR, load_certificate};
use super::pgp_io_tests::pgp_key;
use super::pgp_key::signed_key;
use super::{
    pgp_decrypt_file, pgp_encrypt_file, pgp_export, pgp_sign_file, pgp_verify_file,
    pgp_verify_file_strict,
};

const DAY: u32 = 86_400;
const ID: &str = "PGP <pgp@example.org>";

fn now() -> u32 {
    Timestamp::now().as_secs()
}

fn refused(field: &'static str) -> Error {
    Error::InvalidInput { field }
}

/// Critical expiration times of a self-signature in the signed part.
fn lifetimes(signature: &Signature) -> Vec<u32> {
    let hashed = &signature.config().unwrap().hashed_subpackets;
    hashed
        .iter()
        .filter_map(|s| match &s.data {
            SubpacketData::KeyExpirationTime(time) if s.is_critical => time.as_secs(),
            _ => None,
        })
        .collect()
}

#[test]
fn both_keys_end_at_the_chosen_time_and_a_new_export_moves_it() {
    let root = tempfile::tempdir().unwrap();
    let path = |name: &str| root.path().join(name);
    let (key, _) = pgp_key(root.path());
    let created = now() - 100 * DAY;
    let mut fingerprints = Vec::new();
    for (name, days) in [("one", 1), ("two", 730)] {
        let before = now();
        let end = pgp_export(&key, created, ID, days, &path(name)).unwrap();
        assert!((before..=now()).contains(&(end - days * DAY)), "{name}");
        let certificate = load_certificate(&path(name)).unwrap();
        let expected = [end - created];
        // The second one covers signatures made before this export.
        let direct = &certificate.details.direct_signatures;
        assert_eq!(direct.len(), 2, "{name}");
        let (new, old) = (&direct[0], &direct[1]);
        assert_eq!([lifetimes(new), lifetimes(old)], [&expected; 2], "{name}");
        assert!(new.created().unwrap().as_secs() >= before, "{name}");
        assert_eq!(old.created().unwrap().as_secs(), created, "{name}");
        let binding = &certificate.public_subkeys[0].signatures[0];
        assert_eq!(lifetimes(binding), expected, "{name}");
        fingerprints.push(pgp::types::KeyDetails::fingerprint(&certificate));
    }
    assert!(fingerprints.iter().all(|f| *f == fingerprints[0]));

    for (created, days) in [
        (created, 0),
        (created, 731),
        (created, u32::MAX),
        (now() + 2 * DAY, 1),
    ] {
        let result = pgp_export(&key, created, ID, days, &path("no"));
        assert_eq!(result.err(), Some(refused("valid_days")), "{days}");
        assert!(!path("no").exists());
    }
}

#[test]
fn an_expired_certificate_keeps_old_signatures_and_messages_and_can_be_renewed() {
    let root = tempfile::tempdir().unwrap();
    let path = |name: &str| root.path().join(name);
    let (key, _) = pgp_key(root.path());
    let created = now() - 100 * DAY;
    fs::write(path("data"), b"text").unwrap();
    let sign = |name| pgp_sign_file(&path("data"), &path(name), &key, created).unwrap();
    let encrypt = |out: &Path, cert| pgp_encrypt_file(&path("data"), out, &[&path(cert)]);
    let verdicts = |sig, cert| {
        [pgp_verify_file, pgp_verify_file_strict]
            .map(|verify| verify(&path("data"), &path(sig), &path(cert)).err())
    };

    pgp_export(&key, created, ID, 1, &path("valid")).unwrap();
    encrypt(&path("message"), "valid").unwrap();
    sign("early");
    assert_eq!(verdicts("early", "valid"), [None, None]);

    // The same key with an end one second from now.
    let lifetime = NonZero::new(now() + 1 - created);
    let signed = signed_key(key.secret().expose(), created, ID, lifetime).unwrap();
    let armored = signed.to_public_key().to_armored_string(ARMOR).unwrap();
    fs::write(path("expired"), armored).unwrap();
    sleep(Duration::from_secs(2));
    sign("late");
    let expired = || Some(refused("signer_expired"));
    assert_eq!(verdicts("early", "expired"), [None, expired()]);
    assert_eq!(verdicts("late", "expired"), [expired(), expired()]);
    let result = encrypt(&path("no"), "expired");
    assert_eq!(result.err(), Some(refused("certificate_expired")));
    assert!(!path("no").exists());

    let _ = pgp_decrypt_file(&path("message"), &path("out"), &key, created).unwrap();
    assert_eq!(fs::read(path("out")).unwrap(), b"text");

    pgp_export(&key, created, ID, 1, &path("renewed")).unwrap();
    assert_eq!(verdicts("late", "renewed"), [None, None]);
    encrypt(&path("again"), "renewed").unwrap();
}
