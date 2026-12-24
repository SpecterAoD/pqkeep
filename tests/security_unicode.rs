//! DE: Unicode: NFKC-Normalisierung, Zählen von Zeichen statt Bytes.
//! EN: Unicode: NFKC normalisation, counting characters instead of bytes.

// DE: Tests dürfen unwrap/expect nutzen (auch in Hilfsfunktionen); Produktionscode nicht.
// EN: Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use pqkeep::security::Reason;

fn bytes(text: &str) -> Vec<u8> {
    common::passphrase(text).expose().to_vec()
}

#[test]
fn nfkc_compatibility_forms() {
    assert_eq!(bytes("ﬁ"), b"fi");
    assert_eq!(bytes("Ａｂｃ１"), b"Abc1");
    assert_eq!(bytes("x²"), b"x2");
}

#[test]
fn composed_and_decomposed_are_equal() {
    // DE: „é“ als ein Zeichen bzw. „e“ + Kombinationsakzent.
    // EN: "é" as one character vs. "e" + combining accent.
    assert_eq!(bytes("Caf\u{e9}"), bytes("Cafe\u{301}"));
    assert_eq!(bytes("\u{c4}pfel"), bytes("A\u{308}pfel"));
}

#[test]
fn characters_not_bytes_are_counted() {
    let p = common::passphrase("äöüß");
    assert_eq!(p.char_count(), 4);
    assert_eq!(p.expose().len(), 8);
    assert_eq!(common::passphrase("👍").char_count(), 1);
    // DE: Emoji-Familie aus 5 Unicode-Zeichen (3 Personen + 2 Verbinder).
    // EN: Emoji family of 5 Unicode characters (3 people + 2 joiners).
    assert_eq!(common::passphrase("👨\u{200d}👩\u{200d}👧").char_count(), 5);
}

#[test]
fn unicode_characters_count_as_characters_not_bytes() {
    // DE: 16 Zeichen (mehr Bytes) gelten nicht als „zu kurz“, erreichen aber keine 128 Bit;
    //     24 Zeichen reichen. EN: 16 characters (more bytes) are not "too short" but stay below
    //     128 bits; 24 characters suffice.
    let short = common::passphrase("Ä7#qL!xÖ2pV$kÜ9d");
    assert_eq!(short.char_count(), 16);
    assert!(short.expose().len() > 16);
    let a = pqkeep::security::assess(&short).unwrap();
    assert!(
        !a.reasons
            .iter()
            .any(|r| matches!(r, Reason::TooShort { .. }))
    );
    assert!(
        a.reasons
            .iter()
            .any(|r| matches!(r, Reason::LowEntropy { .. }))
    );
    let long = common::passphrase("Ä7#qL!xÖ2pV$kÜ9dŻ4ńW&ß8");
    assert!(
        pqkeep::security::assess(&long).unwrap().is_strong(),
        "{:?}",
        pqkeep::security::assess(&long).unwrap().reasons
    );
}

#[test]
fn umlauts_count_as_letters_not_special() {
    let a = pqkeep::security::assess(&common::passphrase("Grünkohl7Äpfelmus")).unwrap();
    assert!(
        a.reasons.contains(&Reason::MissingSpecial),
        "{:?}",
        a.reasons
    );
    assert!(!a.reasons.contains(&Reason::MissingLowercase));
}

#[test]
fn space_counts_as_special() {
    let a = pqkeep::security::assess(&common::passphrase("Grünkohl 7 Äpfelmus")).unwrap();
    assert!(
        !a.reasons.contains(&Reason::MissingSpecial),
        "{:?}",
        a.reasons
    );
}

#[test]
fn fullwidth_sequence_detected_after_normalisation() {
    let a = pqkeep::security::assess(&common::passphrase("Bm7#qLx2!Vp9$Kd4１２３４")).unwrap();
    assert!(a.reasons.contains(&Reason::Sequence), "{:?}", a.reasons);
}

#[test]
fn from_string_normalises_like_new() {
    let p = pqkeep::passphrase::Passphrase::from_string("Ａｂｃ１".to_owned()).unwrap();
    assert_eq!(p.expose(), b"Abc1");
}
