//! Hash along the stream, limits of the candidates (#619).
#![allow(clippy::unwrap_used)]

use pgp::crypto::hash::HashAlgorithm;

use super::*;

/// ML-DSA-65+Ed25519 with SHA3-512.
const KIND: u8 = 30;
const SHA3_512: u8 = 14;
const TEXT: &[u8] = b"\nfirst\r\nsecond\nthird\r\r\n\n\r lone\rCR\r";

fn candidate(typ: u8) -> Candidate {
    Candidate::new(Some(1), [typ, KIND, SHA3_512], &[7; 32]).unwrap()
}

fn hash(typ: u8, parts: &[&[u8]]) -> Box<[u8]> {
    let mut candidate = candidate(typ);
    for part in parts {
        candidate.update(part);
    }
    candidate.hasher.finalize()
}

fn expected(data: &[u8]) -> Vec<u8> {
    let salted = [&[7; 32][..], data].concat();
    HashAlgorithm::Sha3_512.digest(&salted).unwrap()
}

/// Line ends that are split between two reads count as one.
#[test]
fn text_is_hashed_with_normalized_line_ends_however_it_is_split() {
    let mut normalized = Vec::new();
    pgp::normalize_lines::NormalizedReader::new(TEXT, pgp::line_writer::LineBreak::Crlf)
        .read_to_end(&mut normalized)
        .unwrap();
    assert_ne!(normalized, TEXT);
    for first in 0..=TEXT.len() {
        for second in first..=TEXT.len() {
            let parts = [&TEXT[..first], &TEXT[first..second], &TEXT[second..]];
            assert_eq!(
                hash(1, &parts)[..],
                expected(&normalized),
                "{first} {second}"
            );
            assert_eq!(hash(0, &parts)[..], expected(TEXT), "{first} {second}");
        }
    }
}

#[test]
fn only_allowed_kinds_become_candidates() {
    let new = |kind, salt: &[u8]| Candidate::new(None, kind, salt).is_some();
    assert!(new([0, KIND, SHA3_512], &[7; 32]));
    assert!(new([1, 31, 8], &[7; 16]));
    for (kind, salt) in [
        // Certification, standalone, RSA, Ed25519, SHA-1, SHA2-384.
        ([0x10, KIND, SHA3_512], 32),
        ([2, KIND, SHA3_512], 32),
        ([0, 1, SHA3_512], 32),
        ([0, 27, SHA3_512], 32),
        ([0, KIND, 2], 16),
        ([0, KIND, 9], 24),
        // Salt lengths.
        ([0, KIND, SHA3_512], 16),
        ([0, KIND, SHA3_512], 0),
        ([0, KIND, 8], 32),
    ] {
        assert!(!new(kind, &vec![7; salt]), "{kind:?} {salt}");
    }
}

/// v6 signature body up to the salt `[7, 7, 7]`.
fn body(hashed: &[u8], unhashed: &[u8]) -> Vec<u8> {
    let length = |area: &[u8]| u32::try_from(area.len()).unwrap().to_be_bytes();
    [
        &[6, 0, KIND, SHA3_512],
        &length(hashed)[..],
        hashed,
        &length(unhashed),
        unhashed,
        &[1, 2, 3, 7, 7, 7],
    ]
    .concat()
}

#[test]
fn the_salt_is_found_behind_the_subpackets() {
    const SALT: Option<&[u8]> = Some(&[7, 7, 7]);
    let two_bytes = [&[192, 8, 100][..], &[0; 199]].concat();
    let five_bytes = [&[255, 0, 0, 0, 2][..], &[100, 0]].concat();
    for hashed in [&[][..], &[2, 100, 0], &two_bytes, &five_bytes] {
        let body = body(hashed, &[1, 100]);
        assert_eq!(salt(&body), SALT);
        assert_eq!(salt(&[&body[..], &[9; 9]].concat()), SALT);
        for length in 0..body.len() {
            assert_eq!(salt(&body[..length]), None, "{length}");
        }
    }
    let one = [1, 100];
    assert_eq!(salt(&body(&one.repeat(100), &one.repeat(28))), SALT);
    assert_eq!(salt(&body(&one.repeat(100), &one.repeat(29))), None);
    // Embedded signature, also critical; longer than its area; without a length.
    for area in [
        &[2, 32, 0][..],
        &[2, 160, 0],
        &[3, 100, 0],
        &[192],
        &[255, 0, 0, 0],
        &[1],
    ] {
        assert_eq!(salt(&body(area, &[])), None, "{area:?}");
    }
    assert_eq!(salt(&[0xFF; 40]), None);
    // Only version 6, as for detached signatures.
    for version in [3, 4, 5, 7] {
        let mut other = body(&[], &[]);
        other[0] = version;
        assert_eq!(salt(&other), None, "{version}");
    }
}

#[test]
fn a_packet_over_the_limit_gives_nothing() {
    assert_eq!(start(&mut &[1; 8][..], 8).unwrap(), [1; 8]);
    assert_eq!(start(&mut &[1; 9][..], 8).unwrap(), [0; 0]);
}
