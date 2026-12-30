//! Signature files with several signatures (#648): one valid signature of the certificate is enough, others are ignored
//! (RFC 9580, 5.2.5; RFC 9980, 3.3). Padding and marker packets are skipped there and in certificates.
#![allow(clippy::unwrap_used, missing_docs)]

#[allow(dead_code)] // shared with `tests/pgp_validity.rs`, which uses the rest
mod pgp_fixture;
#[allow(dead_code)] // shared with `tests/pgp_signed_message.rs`, which uses the rest
mod pgp_message;
#[allow(dead_code)] // shared with `tests/pgp_signed_message.rs`, which uses the rest
mod pgp_signed;

use std::fs;
use std::sync::LazyLock;

use pgp::composed::SignedPublicKey;
use pgp::packet::{RevocationCode, SignatureType, SubpacketData};
use pgp::ser::Serialize;
use pgp::types::{ExpirationDuration, KeyDetails};
use pgp_fixture::{ago, direct, lasting, on_subkey, reason, with_direct};
use pgp_signed::{OTHER, SIGNER, field, packet, sign, sign_with};
use pqkeep_container::Error;

#[global_allocator]
static ALLOCATOR: secretrun::SecretAlloc = secretrun::SecretAlloc::system();

const DATA: &[u8] = b"signed\n";
const MARKER: &[u8] = b"\xCA\x03PGP";
const DAMAGED: Error = field("openpgp");
const INVALID: Error = Error::InvalidSignature;

type Outcome = Result<(), Error>;

fn verify_bytes(certificate: &[u8], data: &[u8], signatures: &[&[u8]], strict: bool) -> Outcome {
    let dir = tempfile::tempdir().unwrap();
    let [data_file, signature, cert] = ["data", "data.sig", "cert"].map(|n| dir.path().join(n));
    fs::write(&data_file, data).unwrap();
    fs::write(&signature, signatures.concat()).unwrap();
    fs::write(&cert, certificate).unwrap();
    let run = if strict {
        pqkeep_openpgp::pgp_verify_file_strict
    } else {
        pqkeep_openpgp::pgp_verify_file
    };
    let fingerprint = run(&data_file, &signature, &cert)?;
    let expected = pqkeep_openpgp::load_certificate(&cert).unwrap();
    assert_eq!(
        fingerprint,
        pqkeep_openpgp::hex(expected.fingerprint().as_bytes())
    );
    Ok(())
}

static CERTIFICATE: LazyLock<Vec<u8>> =
    LazyLock::new(|| SIGNER.to_public_key().to_bytes().unwrap());

fn verify(signatures: &[&[u8]]) -> Outcome {
    verify_bytes(&CERTIFICATE, DATA, signatures, false)
}

/// Signature packet of `SIGNER` made a day ago, with `extra` hashed subpackets.
fn own_with(extra: Vec<SubpacketData>, data: &[u8]) -> Vec<u8> {
    let key = &SIGNER.primary_key;
    sign_with(key, SignatureType::Binary, ago(1), extra, data).signature
}

fn own() -> Vec<u8> {
    sign(&SIGNER, DATA).signature
}

/// Signature that names a key of the certificate, over other data.
fn wrong() -> Vec<u8> {
    sign(&SIGNER, b"other data").signature
}

fn foreign() -> Vec<u8> {
    sign(&OTHER, DATA).signature
}

fn expired() -> Vec<u8> {
    let lifetime = SubpacketData::SignatureExpirationTime(ExpirationDuration::from_secs(
        std::num::NonZero::new(60).unwrap(),
    ));
    own_with(vec![lifetime], DATA)
}

fn for_recipient() -> Vec<u8> {
    let recipient = SubpacketData::IntendedRecipientFingerprint(OTHER.fingerprint());
    own_with(vec![recipient], DATA)
}

/// A v4 Ed25519 signature body: never parsed, so the rest does not matter.
fn classic() -> Vec<u8> {
    [&[4, 0, 22, 8][..], &[0x11; 90]].concat()
}

/// Signatures that are never handed to rPGP, and the error if there is nothing else.
fn not_allowed() -> Vec<(Vec<u8>, Error)> {
    let body = classic();
    let length = u8::try_from(body.len()).unwrap();
    let legacy = |head: &[u8]| [head, &body].concat();
    vec![
        (packet(2, &body), Error::Unsupported),
        // Legacy packet format with a length of 1, 2 and 4 bytes.
        (legacy(&[0x88, length]), Error::Unsupported),
        (legacy(&[0x89, 0, length]), Error::Unsupported),
        (legacy(&[0x8A, 0, 0, 0, length]), Error::Unsupported),
        // Unknown version, unknown algorithm, SHA-1, nothing in it.
        (packet(2, &[7; 40]), Error::Unsupported),
        (packet(2, &[6, 0, 99, 14, 0, 0]), Error::Unsupported),
        (packet(2, &[6, 0, 30, 2, 0, 0]), Error::Unsupported),
        (packet(2, &[]), DAMAGED),
        (packet(2, &[6, 0]), DAMAGED),
    ]
}

#[test]
fn a_valid_signature_counts_next_to_those_of_others_in_every_order() {
    assert_eq!(verify(&[&own()]), Ok(()), "control");
    assert_eq!(verify(&[&foreign()]), Err(INVALID), "control");
    for other in [foreign(), wrong(), expired(), for_recipient()] {
        assert!(verify(&[&other]).is_err());
        assert_eq!(verify(&[&own(), &other]), Ok(()));
        assert_eq!(verify(&[&other, &own()]), Ok(()));
        assert_eq!(verify(&[&other, &own(), &other]), Ok(()));
    }
}

/// The filter lets these pass: rPGP cannot parse the first and finds bytes left over in the second.
fn damaged() -> [(Vec<u8>, Error); 2] {
    let mut longer = own()[6..].to_vec();
    longer.push(0);
    let broken = [&[6, 0, 30, 14][..], &[0xFF; 40]].concat();
    [(packet(2, &broken), DAMAGED), (packet(2, &longer), INVALID)]
}

/// The same errors as before several signatures were evaluated.
#[test]
fn a_single_signature_keeps_its_own_error() {
    let checked = [
        (own(), None),
        (foreign(), Some(INVALID)),
        (wrong(), Some(INVALID)),
        (expired(), Some(field("signature_expired"))),
        (for_recipient(), Some(field("signature_for_message"))),
    ];
    let refused = not_allowed().into_iter().chain(damaged());
    for (signature, error) in checked
        .into_iter()
        .chain(refused.map(|(signature, error)| (signature, Some(error))))
    {
        assert_eq!(
            verify(&[&signature]).err(),
            error,
            "{:?}",
            signature.get(..9)
        );
    }
}

#[test]
fn signatures_that_are_not_allowed_or_damaged_are_ignored_next_to_a_valid_one() {
    for (other, _) in not_allowed().into_iter().chain(damaged()) {
        let head = &other[..other.len().min(9)];
        assert_eq!(verify(&[&other, &own()]), Ok(()), "{head:?}");
        assert_eq!(verify(&[&own(), &other]), Ok(()), "{head:?}");
        assert_eq!(verify(&[&other, &foreign()]), Err(INVALID), "{head:?}");
    }
}

/// The first reason that says more than "invalid" is reported, whatever is not allowed only if nothing else is there.
#[test]
fn without_a_valid_signature_the_most_telling_reason_is_reported() {
    let expired_field = Err(field("signature_expired"));
    let recipient_field = Err(field("signature_for_message"));
    let classic = packet(2, &classic());
    assert_eq!(verify(&[&foreign(), &foreign()]), Err(INVALID));
    assert_eq!(verify(&[&wrong(), &foreign()]), Err(INVALID));
    assert_eq!(verify(&[&wrong(), &classic]), Err(INVALID));
    assert_eq!(verify(&[&wrong(), &expired()]), expired_field);
    assert_eq!(
        verify(&[&classic, &expired(), &for_recipient()]),
        expired_field
    );
    assert_eq!(
        verify(&[&for_recipient(), &foreign(), &expired()]),
        recipient_field
    );
    assert_eq!(
        verify(&[&classic, &packet(2, &[])]),
        Err(Error::Unsupported)
    );
    assert_eq!(verify(&[&packet(2, &[]), &classic]), Err(DAMAGED));
}

#[test]
fn a_changed_file_is_refused_with_any_number_of_signatures() {
    let signatures = [&foreign()[..], &own(), &own()];
    let check = |data: &[u8]| verify_bytes(&CERTIFICATE, data, &signatures, false);
    assert_eq!(check(DATA), Ok(()), "control");
    assert_eq!(check(b"signed!"), Err(INVALID));
    assert_eq!(check(b""), Err(INVALID));
}

/// As in messages: up to 16 that name a key of the certificate. Those of others do not count.
#[test]
fn at_most_sixteen_signatures_of_the_certificate_are_checked() {
    let (own, wrong, foreign) = (own(), wrong(), foreign());
    let after = |first: &[u8], count| verify(&[&first.repeat(count), &own]);
    assert_eq!(after(&wrong, 15), Ok(()));
    assert_eq!(after(&wrong, 16), Err(field("too_many_signatures")));
    assert_eq!(after(&foreign, 100), Ok(()));
    assert_eq!(after(&packet(2, &classic()), 100), Ok(()));
    // Valid ones count as well: the answer does not depend on the order.
    assert_eq!(
        verify(&[&own, &wrong.repeat(16)]),
        Err(field("too_many_signatures"))
    );
}

#[test]
fn strict_needs_one_signature_whose_key_is_valid_now() {
    let retired = reason(Some(RevocationCode::KeyRetired));
    let revocation = on_subkey(
        &SIGNER,
        0,
        SignatureType::SubkeyRevocation,
        ago(10),
        retired,
    );
    let mut public = SIGNER.to_public_key();
    public.public_subkeys[0].signatures.push(revocation);
    let subkey = &SIGNER.secret_subkeys[0].key;
    let old = sign_with(subkey, SignatureType::Binary, ago(50), vec![], DATA).signature;
    let revoked = Err(field("signer_revoked"));
    let check = |public: &SignedPublicKey, signatures: &[&[u8]]| {
        let certificate = public.to_bytes().unwrap();
        [false, true].map(|strict| verify_bytes(&certificate, DATA, signatures, strict))
    };
    assert_eq!(check(&public, &[&old]), [Ok(()), revoked.clone()]);
    assert_eq!(check(&public, &[&old, &old]), [Ok(()), revoked]);
    for signatures in [[&old[..], &own()], [&own(), &old]] {
        assert_eq!(check(&public, &signatures), [Ok(()), Ok(())]);
    }
    // The whole certificate has expired: no signature helps.
    let public = with_direct(&SIGNER, vec![direct(&SIGNER, ago(100), vec![lasting(60)])]);
    let expired = Err(field("signer_expired"));
    assert_eq!(check(&public, &[&own(), &old]), [Ok(()), expired]);
}

/// Text signatures cover normalized line ends, over more data than one read.
#[test]
fn text_and_binary_signatures_are_checked_in_one_pass() {
    let data = b"a line\nand one with CR LF\r\n".repeat(20_000);
    let key = &SIGNER.primary_key;
    let text = sign_with(key, SignatureType::Text, ago(1), vec![], &data).signature;
    let standalone = sign_with(key, SignatureType::Binary, ago(1), vec![], &data).signature;
    let changed = [&data[..], b"x"].concat();
    for signature in [&text, &standalone] {
        for signatures in [&[&signature[..]][..], &[&wrong(), signature]] {
            assert_eq!(verify_bytes(&CERTIFICATE, &data, signatures, false), Ok(()));
            assert_eq!(
                verify_bytes(&CERTIFICATE, &changed, signatures, false),
                Err(INVALID)
            );
        }
    }
}

#[test]
fn padding_and_marker_are_skipped_in_every_position_of_a_signature_file() {
    let own = own();
    let padding = packet(21, &[7; 300]);
    let legacy_marker = b"\xA8\x03PGP";
    for skipped in [&padding[..], &packet(21, &[]), MARKER, legacy_marker] {
        assert_eq!(verify(&[skipped, &own]), Ok(()));
        assert_eq!(verify(&[&own, skipped]), Ok(()));
        assert_eq!(
            verify(&[skipped, &foreign(), skipped, &own, skipped]),
            Ok(())
        );
        assert_eq!(verify(&[skipped]), Err(DAMAGED));
        assert_eq!(verify(&[skipped, &foreign()]), Err(INVALID));
    }
    for (broken, error) in [
        (packet(10, b"PGPX"), DAMAGED),
        (padding[..299].to_vec(), DAMAGED),
        (vec![0xD5], DAMAGED),
        (vec![0xD5, 0xE9, 0], Error::Unsupported),
        // Legacy format without a length.
        (vec![0x8B, 4], Error::Unsupported),
        (packet(6, &[6; 40]), Error::Unsupported),
    ] {
        assert_eq!(verify(&[&own, &broken]), Err(error), "{broken:?}");
    }
    // 4096 packets, 1 MiB.
    assert_eq!(verify(&[&MARKER.repeat(4095), &own]), Ok(()));
    assert_eq!(verify(&[&MARKER.repeat(4096), &own]), Err(DAMAGED));
    let filled = |size| verify(&[&packet(21, &vec![0; size - own.len() - 6]), &own]);
    assert_eq!(filled(1024 * 1024), Ok(()));
    assert_eq!(filled(1024 * 1024 + 1), Err(DAMAGED));
}

/// The packets of a certificate written by rPGP.
fn split(mut data: &[u8]) -> Vec<&[u8]> {
    let mut packets = Vec::new();
    while !data.is_empty() {
        let end = match data[1] {
            length @ 0..=191 => 2 + usize::from(length),
            high @ 192..=223 => 3 + (usize::from(high - 192) << 8) + usize::from(data[2]) + 192,
            _ => 6 + usize::try_from(u32::from_be_bytes(data[2..6].try_into().unwrap())).unwrap(),
        };
        let (packet, rest) = data.split_at(end);
        packets.push(packet);
        data = rest;
    }
    packets
}

#[test]
fn padding_and_marker_are_skipped_in_every_position_of_a_certificate() {
    let own = own();
    let packets = split(&CERTIFICATE);
    assert!(packets.len() >= 7);
    let padding = packet(21, &[7; 300]);
    for skipped in [&padding[..], MARKER] {
        for at in 0..=packets.len() {
            let certificate = [
                &packets[..at].concat()[..],
                skipped,
                &packets[at..].concat(),
            ]
            .concat();
            assert_eq!(
                verify_bytes(&certificate, DATA, &[&own], false),
                Ok(()),
                "{at}"
            );
        }
        let all = [skipped, &packets.join(skipped)].concat();
        assert_eq!(verify_bytes(&all, DATA, &[&own], false), Ok(()));
        assert_eq!(verify_bytes(skipped, DATA, &[&own], false), Err(DAMAGED));
    }
    let marker = packet(10, b"PG");
    let certificate = [&CERTIFICATE[..], &marker].concat();
    assert_eq!(
        verify_bytes(&certificate, DATA, &[&own], false),
        Err(DAMAGED)
    );
}
