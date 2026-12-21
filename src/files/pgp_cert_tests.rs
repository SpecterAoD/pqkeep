//! DE: `OpenPGP`-Zertifikate: Armor, Größengrenze, Hex (Mutationslauf PR #498).
//! EN: `OpenPGP` certificates: armor, size limit, hex (mutation run PR #498).
#![allow(clippy::unwrap_used)]

use super::pgp_cert::{MAX_SMALL, dearmor, hex, small_file};

const BODY: &str =
    "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g\nISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0BB";

fn armored(begin: &str, headers: &str) -> String {
    format!("{begin}\n{headers}\n{BODY}\n=AbCd\n-----END PGP SIGNATURE-----\n")
}

fn expected() -> Vec<u8> {
    (0u8..=0x41).collect()
}

#[test]
fn armor_with_and_without_headers_decodes_every_body_line() {
    let begin = "-----BEGIN PGP SIGNATURE-----";
    assert_eq!(dearmor(armored(begin, "").as_bytes()).unwrap(), expected());
    let with = armored(begin, "Comment: test\nVersion: x\n");
    assert_eq!(dearmor(with.as_bytes()).unwrap(), expected());
    assert_eq!(
        dearmor(&[0x80, 1, 2]).unwrap(),
        vec![0x80, 1, 2],
        "binary passes through"
    );
}

/// DE: Fehlt die Leerzeile nach der Kopfzeile, gehen keine Datenzeilen als vermeintliche Kopffelder verloren.
/// EN: Without the blank line after the begin line, no body line is lost as a supposed header.
#[test]
fn armor_without_a_blank_line_keeps_every_body_line() {
    let text =
        format!("-----BEGIN PGP SIGNATURE-----\n{BODY}\n=AbCd\n-----END PGP SIGNATURE-----\n");
    assert_eq!(dearmor(text.as_bytes()).unwrap(), expected());
}

#[test]
fn a_broken_begin_line_is_refused() {
    for begin in [
        "-----BEGIN PGP SIGNATURE",
        "BEGIN PGP SIGNATURE-----",
        "-----BEGIN XYZ-----",
    ] {
        assert!(dearmor(armored(begin, "").as_bytes()).is_err(), "{begin}");
    }
}

#[test]
fn small_files_are_limited_exactly() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f");
    let limit = usize::try_from(MAX_SMALL).unwrap();
    std::fs::write(&path, vec![0xc0; limit]).unwrap();
    assert_eq!(small_file(&path).unwrap().len(), limit, "exactly the limit");
    std::fs::write(&path, vec![0xc0; limit + 1]).unwrap();
    assert!(small_file(&path).is_err(), "one byte over the limit");
}

#[test]
fn hex_is_lowercase_and_padded() {
    assert_eq!(hex(&[0x0a, 0xff, 0x00]), "0aff00");
}
