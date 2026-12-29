//! `OpenPGP` key from raw material (#479).
#![allow(clippy::unwrap_used)]

use pgp::packet::{Signature, SubpacketType};
use pgp::ser::Serialize;
use pgp::types::KeyDetails as _;

use super::pgp_key::{
    PUBLIC_LEN, SECRET_LEN, fingerprint, generate, public_from_secret, signed_key,
};
use crate::pgp_filter::{Kind, check};

const CREATED: u32 = 1_766_188_800;

#[test]
fn material_has_fixed_lengths_and_a_stable_public_part() {
    let (mut secret, public) = generate().unwrap();
    assert_eq!(secret.len(), SECRET_LEN);
    assert_eq!(public.len(), PUBLIC_LEN);
    assert_eq!(public_from_secret(&secret).unwrap(), public);
    secret.truncate(SECRET_LEN - 1);
    assert!(public_from_secret(&secret).is_err());
}

#[test]
fn rebuilt_certificate_keeps_its_fingerprint_and_passes_the_pre_filter() {
    let (secret, _) = generate().unwrap();
    let first = signed_key(secret.expose(), CREATED, "Backup <backup@example.org>").unwrap();
    let second = signed_key(secret.expose(), CREATED, "Backup <backup@example.org>").unwrap();
    assert_eq!(first.fingerprint(), second.fingerprint());
    let public = public_from_secret(&secret).unwrap();
    assert_eq!(
        fingerprint(&public, CREATED).unwrap(),
        crate::hex(first.fingerprint().as_bytes()),
        "fingerprint without unlocking matches the signed key"
    );
    let later = signed_key(secret.expose(), CREATED + 1, "Backup <backup@example.org>").unwrap();
    assert_ne!(
        first.fingerprint(),
        later.fingerprint(),
        "creation time is part of v6 identity"
    );
    let certificate = first.to_public_key().to_bytes().unwrap();
    assert_eq!(check(&certificate, Kind::Certificate), Ok(()));
}

/// Fixed container layout (160-byte secret, 3200-byte public part) – format contract.
#[test]
fn key_material_layout_is_fixed() {
    assert_eq!(SECRET_LEN, 160);
    assert_eq!(PUBLIC_LEN, 3200);
}

/// RFC 9580, 5.2.3.11 and 5.2.3.29: creation time and key flags SHOULD be critical.
#[test]
fn self_signatures_mark_creation_time_and_key_flags_as_critical() {
    let (secret, _) = generate().unwrap();
    let key = signed_key(secret.expose(), CREATED, "Backup <backup@example.org>").unwrap();
    let kinds = |signature: &Signature| -> Vec<(SubpacketType, bool)> {
        let hashed = &signature.config().unwrap().hashed_subpackets;
        hashed.iter().map(|s| (s.typ(), s.is_critical)).collect()
    };
    let time = (SubpacketType::SignatureCreationTime, true);
    let issuer = (SubpacketType::IssuerFingerprint, false);
    let flags = (SubpacketType::KeyFlags, true);
    assert_eq!(
        kinds(&key.details.direct_signatures[0]),
        [
            time,
            issuer,
            flags,
            (SubpacketType::Features, false),
            (SubpacketType::PreferredSymmetricAlgorithms, false),
            (SubpacketType::PreferredHashAlgorithms, false),
            (SubpacketType::PreferredCompressionAlgorithms, false),
            (SubpacketType::PreferredAead, false),
        ]
    );
    let main_id = (SubpacketType::PrimaryUserId, false);
    assert_eq!(
        kinds(&key.details.users[0].signatures[0]),
        [time, issuer, main_id]
    );
    assert_eq!(
        kinds(&key.secret_subkeys[0].signatures[0]),
        [time, issuer, flags]
    );
    key.verify_bindings().unwrap();
}
