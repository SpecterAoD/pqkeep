//! DE: `OpenPGP`-Schlüssel aus Rohmaterial (#479). EN: `OpenPGP` key from raw material (#479).
#![allow(clippy::unwrap_used)]

use pgp::ser::Serialize;
use pgp::types::KeyDetails as _;

use super::pgp_key::{
    PUBLIC_LEN, SECRET_LEN, fingerprint, generate, public_from_secret, signed_key,
};
use crate::openpgp::pgp_filter::{Kind, check};

const CREATED: u32 = 1_766_188_800;

#[test]
fn material_has_fixed_lengths_and_a_stable_public_part() {
    let (secret, public) = generate().unwrap();
    assert_eq!(secret.len(), SECRET_LEN);
    assert_eq!(public.len(), PUBLIC_LEN);
    assert_eq!(public_from_secret(secret.expose()).unwrap(), public);
    assert!(public_from_secret(&secret.expose()[1..]).is_err());
}

#[test]
fn rebuilt_certificate_keeps_its_fingerprint_and_passes_the_pre_filter() {
    let (secret, _) = generate().unwrap();
    let first = signed_key(secret.expose(), CREATED, "Backup <backup@example.org>").unwrap();
    let second = signed_key(secret.expose(), CREATED, "Backup <backup@example.org>").unwrap();
    assert_eq!(first.fingerprint(), second.fingerprint());
    let public = public_from_secret(secret.expose()).unwrap();
    assert_eq!(
        fingerprint(&public, CREATED).unwrap(),
        crate::openpgp::hex(first.fingerprint().as_bytes()),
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

/// DE: Festes Containerlayout (160 Byte Geheimnis, 3200 Byte öffentlicher Teil) – Formatvertrag.
/// EN: Fixed container layout (160-byte secret, 3200-byte public part) – format contract.
#[test]
fn key_material_layout_is_fixed() {
    assert_eq!(SECRET_LEN, 160);
    assert_eq!(PUBLIC_LEN, 3200);
}
