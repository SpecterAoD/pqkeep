//! DE: Zulassungsliste der `OpenPGP`-Vorprüfung (#479). EN: Allow-list of the `OpenPGP` pre-filter.

use super::pgp_filter::{Kind, Refusal, check};

/// DE/EN: Paket im neuen Format mit 1-, 2- oder 5-Byte-Länge / new-format packet.
fn pkt(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xc0 | tag];
    match body.len() {
        len @ 0..=191 => out.push(u8::try_from(len).unwrap_or(0)),
        len @ 192..=8383 => {
            let rest = len - 192;
            out.push(u8::try_from(rest / 256 + 192).unwrap_or(0));
            out.push(u8::try_from(rest % 256).unwrap_or(0));
        }
        len => {
            out.push(255);
            out.extend_from_slice(&u32::try_from(len).unwrap_or(0).to_be_bytes());
        }
    }
    out.extend_from_slice(body);
    out
}

fn key(version: u8, algorithm: u8) -> Vec<u8> {
    let mut body = vec![version, 0, 0, 0, 1, algorithm];
    body.resize(64, 0x11);
    body
}

fn sig(algorithm: u8, hash: u8) -> Vec<u8> {
    let mut body = vec![6, 0x13, algorithm, hash];
    body.resize(80, 0x22);
    body
}

fn pkesk(algorithm: u8) -> Vec<u8> {
    let mut body = vec![6, 33, 6];
    body.extend_from_slice(&[0x33; 32]);
    body.push(algorithm);
    body.resize(140, 0x44);
    body
}

fn seipd(version: u8, cipher: u8, aead: u8) -> Vec<u8> {
    let mut body = vec![version, cipher, aead, 6];
    body.extend_from_slice(&[0x55; 32]);
    body.resize(300, 0x66);
    body
}

fn certificate(primary: u8, sub: u8) -> Vec<u8> {
    [
        pkt(6, &key(6, primary)),
        pkt(13, b"Backup <backup@example.org>"),
        pkt(2, &sig(primary, 12)),
        pkt(14, &key(6, sub)),
        pkt(2, &sig(primary, 12)),
    ]
    .concat()
}

fn message(algorithm: u8, recipients: usize) -> Vec<u8> {
    let mut out: Vec<u8> = (0..recipients)
        .flat_map(|_| pkt(1, &pkesk(algorithm)))
        .collect();
    out.extend(pkt(18, &seipd(2, 9, 2)));
    out
}

fn unsupported(data: &[u8], kind: Kind) {
    assert!(
        matches!(check(data, kind), Err(Refusal::Unsupported(_))),
        "{kind:?} accepted"
    );
}

#[test]
fn rfc9980_certificates_pass_and_classic_algorithms_are_refused() {
    for (primary, sub) in [(30, 35), (31, 36), (30, 31)] {
        assert_eq!(check(&certificate(primary, sub), Kind::Certificate), Ok(()));
    }
    // DE/EN: RSA (1), ECDH (18), ECDSA/NIST (19), EdDSA-Legacy (22), Ed25519 allein (27).
    for classic in [1, 18, 19, 22, 27] {
        unsupported(&certificate(classic, 35), Kind::Certificate);
        unsupported(&certificate(30, classic), Kind::Certificate);
    }
    // DE/EN: Primärschlüssel muss signieren können / primary must be a signing key.
    unsupported(&certificate(35, 35), Kind::Certificate);
    unsupported(
        &[pkt(6, &key(4, 30)), pkt(13, b"x")].concat(),
        Kind::Certificate,
    );
    unsupported(
        &[pkt(6, &key(6, 30)), pkt(17, b"photo")].concat(),
        Kind::Certificate,
    );
    unsupported(
        &[pkt(6, &key(6, 30)), pkt(2, &sig(30, 2))].concat(),
        Kind::Certificate,
    );
}

#[test]
fn rfc9980_messages_pass_and_everything_else_is_refused() {
    assert_eq!(check(&message(35, 1), Kind::Message), Ok(()));
    assert_eq!(check(&message(36, 64), Kind::Message), Ok(()));
    unsupported(&message(18, 1), Kind::Message);
    unsupported(&message(35, 65), Kind::Message);
    let seipd_v1 = [pkt(1, &pkesk(35)), pkt(18, &seipd(1, 9, 2))].concat();
    unsupported(&seipd_v1, Kind::Message);
    let aes128 = [pkt(1, &pkesk(35)), pkt(18, &seipd(2, 7, 2))].concat();
    unsupported(&aes128, Kind::Message);
    let password = [pkt(3, &[6, 9, 2]), pkt(18, &seipd(2, 9, 2))].concat();
    unsupported(&password, Kind::Message);
    let compressed = [pkt(1, &pkesk(35)), pkt(8, &[2, 0x78])].concat();
    unsupported(&compressed, Kind::Message);
    assert!(check(&pkt(18, &seipd(2, 9, 2)), Kind::Message).is_err());
    let trailing = [message(35, 1), pkt(21, &[0; 4])].concat();
    assert_eq!(
        check(&trailing, Kind::Message),
        Err(Refusal::Malformed("trailing data"))
    );
}

#[test]
fn signatures_only_with_rfc9980_algorithms_and_strong_hashes() {
    assert_eq!(check(&pkt(2, &sig(31, 14)), Kind::Signature), Ok(()));
    unsupported(&pkt(2, &sig(19, 8)), Kind::Signature);
    unsupported(&pkt(2, &sig(30, 2)), Kind::Signature);
    unsupported(&pkt(6, &key(6, 30)), Kind::Signature);
}

#[test]
fn packet_framing_is_strict() {
    let mut legacy = pkt(6, &key(6, 30));
    legacy[0] = 0x80 | (6 << 2);
    unsupported(&legacy, Kind::Certificate);
    assert_eq!(
        check(&[0x40, 0], Kind::Certificate),
        Err(Refusal::Malformed("not a packet"))
    );
    assert!(matches!(
        check(&[0xc6, 200], Kind::Certificate),
        Err(Refusal::Malformed(_))
    ));
    assert_eq!(
        check(&[], Kind::Certificate),
        Err(Refusal::Malformed("empty"))
    );
    // DE/EN: 2- und 5-Byte-Längen / two- and five-byte lengths.
    let long_uid = vec![b'a'; 300];
    let big_uid = vec![b'b'; 9000];
    let cert = [pkt(6, &key(6, 30)), pkt(13, &long_uid), pkt(13, &big_uid)].concat();
    assert_eq!(check(&cert, Kind::Certificate), Ok(()));
    // DE/EN: Teil-Längen nur für SEIPD / partial lengths only for SEIPD.
    let mut partial = pkt(1, &pkesk(35));
    partial.extend([0xc0 | 0x12, 0xe0 | 0x09]);
    partial.extend(seipd(2, 9, 2));
    assert_eq!(check(&partial, Kind::Message), Ok(()));
    unsupported(&[0xc0 | 0x0d, 0xe9, b'x'], Kind::Certificate);
}

/// DE: Unverschlüsseltes Padding vor oder zwischen den Empfängern wird abgelehnt (Padding gehört in den
/// verschlüsselten Teil); eine Nachricht beginnt immer mit einem PKESK. Fuzz-Fund aus PR #498.
/// EN: Unencrypted padding before or between recipients is refused (padding belongs inside the encrypted
/// part); a message always starts with a PKESK. Fuzz finding from PR #498.
#[test]
fn outer_padding_is_refused_and_messages_start_with_a_pkesk() {
    let body = message(35, 1);
    let (first, rest) = body.split_at(pkesk(35).len() + 2);
    for data in [
        [pkt(21, &[0; 4]), body.clone()].concat(),
        [first.to_vec(), pkt(21, &[0; 4]), rest.to_vec()].concat(),
    ] {
        unsupported(&data, Kind::Message);
        assert!(super::pgp_filter::check_message_prefix(&data, data.len() as u64).is_err());
    }
    let found = [
        0xd5, 0x04, 0xff, 0xdf, 0x00, 0xfa, 0xc1, 0x06, 0x06, 0x00, 0x23,
    ];
    assert!(check(&[&found[..], &body[..]].concat(), Kind::Message).is_err());
    assert!(check(&body, Kind::Message).is_ok(), "control");
}

/// DE: Grenzwerte der Vorprüfung (Mutationslauf PR #498): Kopfbits, Teil-Längen, Empfänger-, Paket-,
/// Chunk- und Salt-Grenzen, anonymer Empfänger, Signatur-Art, Nachricht ohne SEIPD.
/// EN: Pre-filter boundaries (mutation run PR #498).
#[test]
fn header_bits_and_partial_lengths_are_strict() {
    use super::pgp_filter::check_message_prefix;
    assert_eq!(
        check(&[0x41, 0], Kind::Message),
        Err(Refusal::Malformed("not a packet"))
    );
    assert_eq!(
        check(&[0x81, 0], Kind::Message),
        Err(Refusal::Unsupported("legacy packet format"))
    );
    let partial = [&[0xc1, 0xe0][..], &pkesk(35)[..]].concat();
    assert_eq!(
        check(&partial, Kind::Message),
        Err(Refusal::Unsupported("partial length"))
    );
    let total = partial.len() as u64;
    assert_eq!(
        check_message_prefix(&partial, total),
        Err(Refusal::Unsupported("partial length"))
    );
}

#[test]
fn recipient_and_packet_limits_are_exact() {
    use super::pgp_filter::check_message_prefix;
    for (count, ok) in [(64, true), (65, false)] {
        let data = message(35, count);
        assert_eq!(check(&data, Kind::Message).is_ok(), ok, "{count}");
        assert_eq!(
            check_message_prefix(&data, data.len() as u64).is_ok(),
            ok,
            "{count}"
        );
    }
    let names = |n: usize| -> Vec<u8> {
        let mut out = pkt(6, &key(6, 30));
        (0..n).for_each(|_| out.extend(pkt(13, b"u")));
        out
    };
    assert!(
        check(&names(4095), Kind::Certificate).is_ok(),
        "4096 packets"
    );
    assert_eq!(
        check(&names(4096), Kind::Certificate),
        Err(Refusal::Malformed("trailing data"))
    );
}

#[test]
fn anonymous_recipients_chunk_and_salt_bounds() {
    let mut anonymous = vec![6, 0, 35];
    anonymous.resize(140, 0x44);
    let data = [pkt(1, &anonymous), pkt(18, &seipd(2, 9, 2))].concat();
    assert!(
        check(&data, Kind::Message).is_ok(),
        "anonymous recipient (key version 0)"
    );
    let with = |chunk: u8, len: usize| {
        let mut body = vec![2, 9, 2, chunk];
        body.resize(len, 0x55);
        [pkt(1, &pkesk(35)), pkt(18, &body)].concat()
    };
    assert!(
        check(&with(16, 36), Kind::Message).is_ok(),
        "chunk 16, salt 32"
    );
    assert!(check(&with(0, 36), Kind::Message).is_ok(), "chunk 0");
    let bad = Err(Refusal::Malformed("SEIPD parameters"));
    assert_eq!(check(&with(17, 36), Kind::Message), bad);
    assert_eq!(check(&with(16, 35), Kind::Message), bad);
}

#[test]
fn signature_files_hold_only_signatures_and_messages_need_encrypted_data() {
    assert!(check(&pkt(2, &sig(30, 12)), Kind::Signature).is_ok());
    assert_eq!(
        check(&pkt(6, &key(6, 30)), Kind::Signature),
        Err(Refusal::Unsupported("signature packet"))
    );
    assert_eq!(
        check(&pkt(1, &pkesk(35)), Kind::Message),
        Err(Refusal::Malformed("no encrypted data"))
    );
}
