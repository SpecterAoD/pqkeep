//! `OpenPGP` key from raw material (#479).
#![allow(clippy::unwrap_used)]

use pgp::packet::{Signature, SubpacketType};
use pgp::ser::Serialize;
use pgp::types::KeyDetails as _;

use pqkeep_container::crypto::{KeyAlgorithm, SecretBytes, rng};

use super::pgp_key::{PGP_HYBRID, PGP_HYBRID_LEVEL5, fingerprint, generate, signed_key};
use crate::pgp_filter::{Kind, check};

const CREATED: u32 = 1_766_188_800;

const KINDS: [KeyAlgorithm; 2] = [PGP_HYBRID, PGP_HYBRID_LEVEL5];

fn material(kind: KeyAlgorithm) -> SecretBytes {
    rng::secret(kind.secret_len()).unwrap()
}

#[test]
fn material_has_fixed_lengths_and_a_stable_public_part() {
    let (secret, public) = generate().unwrap();
    assert_eq!(PGP_HYBRID.public_from_secret(&secret).unwrap(), public);
    for (kind, other) in [(KINDS[0], KINDS[1]), (KINDS[1], KINDS[0])] {
        let mut secret = material(kind);
        let public = kind.public_from_secret(&secret).unwrap();
        assert_eq!(public.len(), kind.public_key_len());
        assert_eq!(kind.public_from_secret(&secret).unwrap(), public);
        assert!(other.public_from_secret(&secret).is_err(), "{kind:?}");
        secret.truncate(kind.secret_len() - 1);
        assert!(kind.public_from_secret(&secret).is_err());
        assert!(signed_key(secret.expose(), CREATED, "x", None).is_err());
        assert!(fingerprint(&public[1..], CREATED).is_err());
    }
}

#[test]
fn rebuilt_certificate_keeps_its_fingerprint_and_passes_the_pre_filter() {
    for kind in KINDS {
        let secret = material(kind);
        let first = signed_key(
            secret.expose(),
            CREATED,
            "Backup <backup@example.org>",
            None,
        )
        .unwrap();
        let second = signed_key(
            secret.expose(),
            CREATED,
            "Backup <backup@example.org>",
            None,
        )
        .unwrap();
        assert_eq!(first.fingerprint(), second.fingerprint());
        let public = kind.public_from_secret(&secret).unwrap();
        assert_eq!(
            fingerprint(&public, CREATED).unwrap(),
            crate::hex(first.fingerprint().as_bytes()),
            "fingerprint without unlocking matches the signed key"
        );
        let later = signed_key(
            secret.expose(),
            CREATED + 1,
            "Backup <backup@example.org>",
            None,
        )
        .unwrap();
        assert_ne!(
            first.fingerprint(),
            later.fingerprint(),
            "creation time is part of v6 identity"
        );
        first.verify_bindings().unwrap();
        let certificate = first.to_public_key().to_bytes().unwrap();
        assert_eq!(check(&certificate, Kind::Certificate), Ok(()));
    }
}

/// Fixed container layout – format contract.
#[test]
fn key_material_layout_is_fixed() {
    let layout = KINDS.map(|kind| (kind.id(), kind.secret_len(), kind.public_key_len()));
    assert_eq!(
        layout,
        [
            ("PGP-MLDSA65ED25519-MLKEM768X25519", 160, 3200),
            ("PGP-MLDSA87ED448-MLKEM1024X448", 209, 4273),
        ]
    );
}

/// The four parts lie in the documented order.
#[test]
fn level5_material_is_ed448_ml_dsa_x448_ml_kem() {
    use pgp::types::{PlainSecretParams, SecretParams};
    let secret = material(PGP_HYBRID_LEVEL5);
    let key = signed_key(secret.expose(), CREATED, "x", None).unwrap();
    let SecretParams::Plain(PlainSecretParams::MlDsa87Ed448(sign)) =
        key.primary_key.secret_params()
    else {
        unreachable!("ML-DSA-87+Ed448 primary key")
    };
    let sub = key.secret_subkeys[0].key.secret_params();
    let SecretParams::Plain(PlainSecretParams::MlKem1024X448(encrypt)) = sub else {
        unreachable!("ML-KEM-1024+X448 subkey")
    };
    let (ed448, ml_dsa) = sign.as_bytes();
    let (x448, ml_kem) = encrypt.as_bytes();
    // X448 is clamped (RFC 7748).
    let mut clamped = secret.expose()[89..145].to_vec();
    clamped[0] &= 0b1111_1100;
    clamped[55] |= 128;
    assert!(ed448[..] == secret.expose()[..57]);
    assert!(ml_dsa[..] == secret.expose()[57..89]);
    assert!(x448[..] == clamped);
    assert!(ml_kem[..] == secret.expose()[145..]);
}

/// RFC 9580, 5.2.3.11 and 5.2.3.29: creation time and key flags SHOULD be critical.
#[test]
fn self_signatures_mark_creation_time_and_key_flags_as_critical() {
    let (secret, _) = generate().unwrap();
    let key = signed_key(
        secret.expose(),
        CREATED,
        "Backup <backup@example.org>",
        None,
    )
    .unwrap();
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

/// Deriving the key and signing are the largest steps that run with `FORMAT`; every self-signature is checked too.
#[test]
fn measured_demand_of_both_levels_fits_the_sizes() {
    use pqkeep_container::crypto::guarded::FORMAT;
    use secretrun::{Public, measure};
    for kind in KINDS {
        let secret = material(kind);
        let (Public(done), usage) = measure(FORMAT, &secret, |secret| {
            let mut out = std::io::sink();
            let key = signed_key(secret.expose(), CREATED, "x", std::num::NonZero::new(1));
            Public(key.is_ok_and(|key| {
                key.verify_bindings().is_ok()
                    && crate::pgp_cert::sign_into(&key, &b"text"[..], &mut out).is_ok()
            }))
        })
        .unwrap();
        println!("{kind:?}: {usage:?}");
        assert!(done && usage.heap_bytes > 0);
        assert!(usage.heap_bytes * 2 <= FORMAT.heap_kib * 1024, "{usage:?}");
    }
}
