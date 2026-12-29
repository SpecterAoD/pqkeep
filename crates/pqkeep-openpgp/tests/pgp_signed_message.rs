//! `pgp_decrypt_verify_file` (#619): only a valid signature of the given certificate inside the message gives an output,
//! by the rules of `pgp_verify_file`, in the same memory as without a certificate.
#![allow(clippy::unwrap_used)]

#[path = "../../secretrun/tests/common/allocator.rs"]
mod allocator;
#[allow(dead_code)] // shared with `tests/pgp_validity.rs`, which uses the rest
mod pgp_fixture;
mod pgp_message;
mod pgp_signed;

use std::num::NonZero;

use pgp::packet::{RevocationCode, SignatureType, Subpacket, SubpacketData};
use pgp::ser::Serialize;
use pgp::types::{ExpirationDuration, KeyDetails, Password, Timestamp};
use pgp_fixture::{DAY, ago, config, direct, lasting, revoked, with_direct};
use pgp_message::LARGE;
use pgp_signed::{
    OTHER, SIGNER, Signed, field, literal, one_pass, packet, packets, sign, sign_with, verify,
    verify_with,
};
use pqkeep_container::Error;

const DATA: &[u8] = b"signed\nand encrypted\r\n";
const MISSING: Error = field("signature_missing");
const TOO_MANY: Error = field("too_many_signatures");
const INVALID: Error = Error::InvalidSignature;

#[test]
fn signatures_of_the_primary_key_and_a_signing_subkey_are_verified() {
    let subkey = &SIGNER.secret_subkeys[0].key;
    for typ in [SignatureType::Binary, SignatureType::Text] {
        for signed in [
            sign_with(&SIGNER.primary_key, typ, ago(1), vec![], DATA),
            sign_with(subkey, typ, ago(1), vec![], DATA),
        ] {
            assert_eq!(verify(&one_pass(&signed, DATA)).unwrap(), DATA);
            // Old style: the signature first.
            assert_eq!(verify(&[signed.signature, literal(DATA)]).unwrap(), DATA);
        }
    }
    assert_eq!(verify(&one_pass(&sign(&SIGNER, b""), b"")).unwrap(), b"");
}

#[test]
fn changed_data_and_other_signers_are_refused() {
    let signed = sign(&SIGNER, DATA);
    let foreign = sign(&OTHER, DATA);
    let mut changed = DATA.to_vec();
    changed[0] ^= 1;
    let mut damaged = signed.clone();
    *damaged.signature.last_mut().unwrap() ^= 1;
    let mut longer = signed.clone();
    longer.signature = packet(2, &[&signed.signature[6..], &[0]].concat());
    // A foreign signature that claims to be from the certificate.
    let claimed = config(
        &OTHER.primary_key,
        SignatureType::Binary,
        ago(1),
        vec![SubpacketData::IssuerFingerprint(SIGNER.fingerprint())],
    );
    let claimed = claimed
        .sign(&OTHER.primary_key, &Password::empty(), DATA)
        .unwrap();
    let claimed = packets(&claimed, SIGNER.fingerprint().as_bytes());
    // Standalone and text instead of binary.
    let [standalone, text] = [2, 1].map(|typ| {
        let mut other = signed.clone();
        (other.one_pass[7], other.signature[7]) = (typ, typ);
        other
    });
    for (name, message) in [
        ("changed data", one_pass(&signed, &changed)),
        (
            "changed data, old style",
            vec![signed.signature.clone(), literal(&changed)],
        ),
        ("shorter", one_pass(&signed, &DATA[1..])),
        ("damaged signature", one_pass(&damaged, DATA)),
        ("longer signature", one_pass(&longer, DATA)),
        ("other signer", one_pass(&foreign, DATA)),
        (
            "other signer, old style",
            vec![foreign.signature, literal(DATA)],
        ),
        ("claimed issuer", one_pass(&claimed, DATA)),
        ("type not allowed", one_pass(&standalone, DATA)),
        ("type changed", one_pass(&text, DATA)),
    ] {
        assert_eq!(verify(&message), Err(INVALID), "{name}");
    }
}

/// Without line ends the hash of the data is the same for both types: only the comparison of the types refuses this.
#[test]
fn the_one_pass_signature_must_announce_the_type_of_the_signature() {
    let data = b"no line ends";
    let mut signed = sign(&SIGNER, data);
    assert!(verify(&one_pass(&signed, data)).is_ok());
    assert_eq!([signed.one_pass[7], signed.signature[7]], [0, 0]);
    signed.one_pass[7] = 1;
    assert_eq!(verify(&one_pass(&signed, data)), Err(INVALID));
}

#[test]
fn a_message_without_a_signature_is_refused() {
    let signed = sign(&SIGNER, DATA);
    assert_eq!(verify(&[literal(DATA)]), Err(MISSING));
    assert_eq!(verify(&[packet(21, &[0; 10]), literal(DATA)]), Err(MISSING));
    // Announced, but not there: a damaged message.
    assert_eq!(
        verify(&[signed.one_pass, literal(DATA)]),
        Err(Error::Decrypt)
    );
    // Not announced.
    assert_eq!(
        verify(&[literal(DATA), signed.signature]),
        Err(Error::Decrypt)
    );
}

/// The rules of `pgp_verify_file`, see `tests/pgp_validity.rs`.
#[test]
fn expiry_and_revocation_count_as_for_detached_signatures() {
    let at = |days| {
        let signed = sign_with(
            &SIGNER.primary_key,
            SignatureType::Binary,
            ago(days),
            vec![],
            DATA,
        );
        one_pass(&signed, DATA)
    };
    let expired = with_direct(&SIGNER, vec![direct(&SIGNER, ago(100), vec![lasting(50)])]);
    assert!(verify_with(&expired, &at(60)).is_ok());
    assert_eq!(verify_with(&expired, &at(10)), Err(field("signer_expired")));
    let retired = revoked(&SIGNER, ago(30), Some(RevocationCode::KeyRetired));
    assert!(verify_with(&retired, &at(60)).is_ok());
    assert_eq!(verify_with(&retired, &at(10)), Err(field("signer_revoked")));
    let compromised = revoked(&SIGNER, ago(30), Some(RevocationCode::KeyCompromised));
    assert_eq!(
        verify_with(&compromised, &at(60)),
        Err(field("signer_revoked"))
    );
    assert_eq!(verify(&at(200)), Err(field("signature_time")));
    let lifetime = SubpacketData::SignatureExpirationTime(ExpirationDuration::from_secs(
        NonZero::new(DAY).unwrap(),
    ));
    let short = sign_with(
        &SIGNER.primary_key,
        SignatureType::Binary,
        ago(2),
        vec![lifetime],
        DATA,
    );
    assert_eq!(
        verify(&one_pass(&short, DATA)),
        Err(field("signature_expired"))
    );
    let future = Timestamp::now().as_secs() + DAY;
    let early = sign_with(
        &SIGNER.primary_key,
        SignatureType::Binary,
        future,
        vec![],
        DATA,
    );
    assert_eq!(
        verify(&one_pass(&early, DATA)),
        Err(field("signature_time"))
    );
}

/// One-pass signatures and signatures are nested like brackets.
#[test]
fn one_valid_signature_of_the_certificate_among_others_is_enough() {
    let (own, foreign) = (sign(&SIGNER, DATA), sign(&OTHER, DATA));
    let wrong = sign(&SIGNER, b"other data");
    let nested = |outer: &Signed, inner: &Signed| {
        verify(&[
            outer.one_pass.clone(),
            packet(21, &[0; 10]),
            inner.one_pass.clone(),
            literal(DATA),
            inner.signature.clone(),
            packet(10, b"PGP"),
            outer.signature.clone(),
        ])
    };
    assert_eq!(nested(&own, &foreign).unwrap(), DATA);
    assert_eq!(nested(&foreign, &own).unwrap(), DATA);
    assert_eq!(nested(&own, &wrong).unwrap(), DATA);
    assert_eq!(nested(&wrong, &own).unwrap(), DATA);
    assert_eq!(nested(&foreign, &foreign), Err(INVALID));
    assert_eq!(nested(&wrong, &wrong), Err(INVALID));
    // Signatures in the wrong order do not belong to their one-pass signature.
    let crossed = [
        &own.one_pass,
        &foreign.one_pass,
        &literal(DATA),
        &own.signature,
        &foreign.signature,
    ];
    assert_eq!(verify(&crossed.map(Clone::clone)), Err(INVALID));
}

/// 16 candidates are kept, however many others there are.
#[test]
fn too_many_signatures_are_an_error() {
    let own = sign(&SIGNER, DATA);
    let foreign = sign(&OTHER, DATA);
    let repeated = |signed: &Signed, count| {
        [
            signed.one_pass.repeat(count),
            literal(DATA),
            signed.signature.repeat(count),
        ]
    };
    assert_eq!(verify(&repeated(&own, 16)).unwrap(), DATA);
    assert_eq!(verify(&repeated(&own, 17)), Err(TOO_MANY));
    assert_eq!(verify(&repeated(&own, 5000)), Err(TOO_MANY));
    assert_eq!(
        verify(&[own.signature.repeat(17), literal(DATA)]),
        Err(TOO_MANY)
    );
    let mut among = vec![foreign.one_pass.repeat(20_000)];
    among.extend(one_pass(&own, DATA));
    among.push(packet(2, &[0; 100]).repeat(20_000));
    assert_eq!(verify(&among).unwrap(), DATA);
}

/// More data than the whole locked region, with every candidate as large as allowed.
#[test]
fn large_messages_and_signatures_stay_within_the_locked_memory() {
    let data = vec![b'\n'; LARGE];
    let signed = sign_with(
        &SIGNER.primary_key,
        SignatureType::Text,
        ago(1),
        vec![],
        &data,
    );
    assert!(verify(&one_pass(&signed, &data)).unwrap() == data);
    assert_eq!(verify(&one_pass(&signed, &data[1..])), Err(INVALID));
    // Every candidate as large as allowed, with as many subpackets as allowed, checked to the last one.
    let filled = |wrong: &[u8], count: usize, length: usize| {
        let primary = &SIGNER.primary_key;
        let own = config(primary, SignatureType::Binary, ago(1), vec![]);
        let mut own = own.sign(primary, &Password::empty(), wrong).unwrap();
        for index in 0..count {
            let free = length - own.to_bytes().unwrap().len();
            // The last one takes the rest: two bytes of length and the type.
            let size = if index + 1 == count { free - 3 } else { 0 };
            let data = SubpacketData::Experimental(100, vec![0; size].into());
            let subpacket = Subpacket::regular(data).unwrap();
            own.unhashed_subpacket_push(subpacket).unwrap();
        }
        let full = packets(&own, SIGNER.fingerprint().as_bytes());
        assert_eq!(full.signature.len(), 6 + length);
        full
    };
    let (full, wrong) = (filled(&data, 126, 8191), filled(DATA, 126, 8191));
    let message = [
        full.one_pass.clone(),
        wrong.one_pass.repeat(15),
        literal(&data),
        wrong.signature.repeat(15),
        full.signature.clone(),
    ];
    assert!(verify(&message).unwrap() == data);
    let old_style = [wrong.signature.repeat(15), full.signature, literal(&data)];
    assert!(verify(&old_style).unwrap() == data);
    for over in [
        filled(&data, 126, 8192),
        filled(&data, 127, 8191),
        filled(&data, 2000, 8191),
    ] {
        assert_eq!(verify(&one_pass(&over, &data)), Err(INVALID));
        assert_eq!(verify(&[over.signature, literal(&data)]), Err(INVALID));
    }
    let huge = packet(2, &vec![6; LARGE]);
    assert_eq!(
        verify(&[signed.one_pass, literal(DATA), huge]),
        Err(INVALID)
    );
}
