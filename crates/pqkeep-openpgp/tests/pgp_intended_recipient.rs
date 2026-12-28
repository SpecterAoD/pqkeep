//! `pgp_decrypt_verify_file` (#619): a signature that names recipients only counts if the own certificate is one of
//! them (RFC 9580, 5.2.3.36). Otherwise a recipient could encrypt the signed content again for someone else.
#![allow(clippy::unwrap_used)]

#[path = "../../secretrun/tests/common/allocator.rs"]
mod allocator;
#[allow(dead_code)] // shared with `tests/pgp_validity.rs`, which uses the rest
mod pgp_fixture;
mod pgp_message;
#[allow(dead_code)] // shared with `tests/pgp_signed_message.rs`, which uses the rest
mod pgp_signed;

use std::sync::{LazyLock, PoisonError};

use pgp::composed::SignedPublicKey;
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::packet::{SignatureType, Subpacket, SubpacketData};
use pgp::types::{Fingerprint, KeyDetails, Password};
use pgp_fixture::{ago, config};
use pgp_signed::{
    OTHER, OWN, SIGNER, Signed, field, literal, one_pass, packets, sign, sign_with, verify,
};
use pqkeep_container::Error;

const DATA: &[u8] = b"signed for someone";
const REFUSED: Error = field("not_intended_recipient");
const INTENDED: u8 = 35;

static CERTIFICATE: LazyLock<SignedPublicKey> = LazyLock::new(|| {
    let own = OWN.lock().unwrap_or_else(PoisonError::into_inner);
    own.certificate()
});

fn own() -> Fingerprint {
    CERTIFICATE.fingerprint()
}

fn other() -> Fingerprint {
    OTHER.fingerprint()
}

fn regular(fingerprint: Fingerprint) -> Subpacket {
    Subpacket::regular(SubpacketData::IntendedRecipientFingerprint(fingerprint)).unwrap()
}

fn critical(fingerprint: Fingerprint) -> Subpacket {
    Subpacket::critical(SubpacketData::IntendedRecipientFingerprint(fingerprint)).unwrap()
}

/// Any content for the subpacket, also what rPGP does not write itself.
fn raw(version: u8, fingerprint: &[u8]) -> Subpacket {
    let body = [&[version][..], fingerprint].concat();
    Subpacket::regular(SubpacketData::Other(INTENDED, body.into())).unwrap()
}

/// Valid signature of [`SIGNER`] over `data` with these subpackets.
fn signed(data: &[u8], hashed: &[Subpacket], unhashed: &[Subpacket]) -> Signed {
    let primary = &SIGNER.primary_key;
    let mut config = config(primary, SignatureType::Binary, ago(1), vec![]);
    config.hashed_subpackets.extend_from_slice(hashed);
    config.unhashed_subpackets.extend_from_slice(unhashed);
    let signature = config.sign(primary, &Password::empty(), data).unwrap();
    packets(&signature, SIGNER.fingerprint().as_bytes())
}

/// Both orders of signature and data.
fn check(hashed: &[Subpacket], unhashed: &[Subpacket]) -> Result<Vec<u8>, Error> {
    let signed = signed(DATA, hashed, unhashed);
    let result = verify(&one_pass(&signed, DATA));
    assert_eq!(verify(&[signed.signature, literal(DATA)]), result);
    result
}

#[test]
fn a_signature_counts_without_recipients_or_if_the_own_certificate_is_one() {
    for hashed in [
        vec![],
        vec![regular(own())],
        vec![critical(own())],
        vec![regular(own()), regular(other())],
        vec![regular(other()), regular(own())],
    ] {
        assert_eq!(check(&hashed, &[]).unwrap(), DATA, "{hashed:?}");
    }
}

/// The signed packets of a message to someone else, encrypted again for the own certificate.
#[test]
fn a_message_encrypted_again_for_someone_else_is_refused() {
    for hashed in [
        vec![regular(other())],
        vec![critical(other())],
        vec![regular(other()), regular(SIGNER.fingerprint())],
        // The primary key is what counts, not the subkey.
        vec![regular(CERTIFICATE.public_subkeys[0].fingerprint())],
    ] {
        assert_eq!(check(&hashed, &[]), Err(REFUSED), "{hashed:?}");
    }
    // Without a certificate the message is decrypted as before, and the signature reported.
    let message = one_pass(&signed(DATA, &[regular(other())], &[]), DATA).concat();
    let own = OWN.lock().unwrap_or_else(PoisonError::into_inner);
    let mode = (AeadAlgorithm::Ocb, ChunkSize::C64KiB);
    let (plain, report) = own.decrypt_reporting(&message, mode, |_| ()).unwrap();
    assert_eq!(plain, DATA);
    assert!(report.unverified_signature);
}

/// Everyone can change the unhashed area.
#[test]
fn only_hashed_recipients_count() {
    assert_eq!(check(&[], &[regular(other())]).unwrap(), DATA);
    assert_eq!(check(&[regular(own())], &[regular(other())]).unwrap(), DATA);
    assert_eq!(check(&[regular(other())], &[regular(own())]), Err(REFUSED));
}

#[test]
fn damaged_recipients_and_other_key_versions_are_refused() {
    let own = own();
    let own = own.as_bytes();
    // Control: written like this, the right content is accepted.
    assert_eq!(check(&[raw(6, own)], &[]).unwrap(), DATA);
    for (version, fingerprint) in [
        (6, &own[..20]),
        (6, &own[..31]),
        (6, &[own, &[0]].concat()),
        (6, &[]),
        (4, own),
        (3, own),
        (0, own),
        (7, own),
    ] {
        let damaged = raw(version, fingerprint);
        let name = format!("{version} {}", fingerprint.len());
        let refused = Err(Error::InvalidSignature);
        assert_eq!(
            check(std::slice::from_ref(&damaged), &[]),
            refused,
            "{name}"
        );
        // Nor beside a good one, in either area.
        let good = raw(6, own);
        assert_eq!(check(&[good.clone(), damaged.clone()], &[]), refused);
        assert_eq!(check(&[good], &[damaged]), refused, "{name}");
    }
    // Well-formed, but the version belongs to the fingerprint.
    assert_eq!(check(&[raw(5, own)], &[]), Err(REFUSED));
    assert_eq!(check(&[raw(4, &own[..20])], &[]), Err(REFUSED));
    assert_eq!(
        check(&[raw(4, &own[..20]), raw(6, own)], &[]).unwrap(),
        DATA
    );
}

#[test]
fn one_signature_for_the_own_certificate_among_others_is_enough() {
    let nested = |outer: &Signed, inner: &Signed| {
        verify(&[
            outer.one_pass.clone(),
            inner.one_pass.clone(),
            literal(DATA),
            inner.signature.clone(),
            outer.signature.clone(),
        ])
    };
    let mine = signed(DATA, &[regular(own())], &[]);
    let forwarded = signed(DATA, &[regular(other())], &[]);
    let wrong = signed(b"other data", &[regular(own())], &[]);
    // Someone else names the own certificate: that says nothing about the signature of the signer.
    let intended = vec![SubpacketData::IntendedRecipientFingerprint(own())];
    let primary = &OTHER.primary_key;
    let stranger = sign_with(primary, SignatureType::Binary, ago(1), intended, DATA);
    for (outer, inner, expected) in [
        (&mine, &forwarded, Ok(DATA.to_vec())),
        (&forwarded, &mine, Ok(DATA.to_vec())),
        (&forwarded, &sign(&SIGNER, DATA), Ok(DATA.to_vec())),
        (&forwarded, &forwarded, Err(REFUSED)),
        (&forwarded, &wrong, Err(REFUSED)),
        (&wrong, &forwarded, Err(REFUSED)),
        (&forwarded, &stranger, Err(REFUSED)),
        (&stranger, &forwarded, Err(REFUSED)),
    ] {
        assert_eq!(nested(outer, inner), expected);
    }
    // An invalid signature is reported as invalid, whomever it names.
    let wrong = signed(b"other data", &[regular(other())], &[]);
    let invalid = Err(Error::InvalidSignature);
    assert_eq!(verify(&one_pass(&wrong, DATA)), invalid);
}
