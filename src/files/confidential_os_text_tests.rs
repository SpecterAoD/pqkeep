//! DE: Verlustbehaftete Ausgabe mit öffentlicher std-Referenz vergleichen.
//! EN: Compare lossy output against a public std oracle.
#![allow(clippy::unwrap_used)]
use super::*;

fn check(name: &OsStr) {
    let expected = format!("prefix/{}", name.to_string_lossy());
    let disclosed = ConfidentialText::from_os_lossy(name).unwrap();
    disclosed.assert_owner_locked();
    assert_eq!(disclosed.expose().unwrap(), name.to_string_lossy());
    let joined = joined_lossy("prefix/", name).unwrap();
    joined.assert_owner_locked();
    assert_eq!(joined.expose().unwrap(), expected);
    #[cfg(not(windows))]
    let actual = joined_lossy("prefix/", name).unwrap();
    #[cfg(windows)]
    let actual = {
        use std::os::windows::ffi::OsStrExt;
        let units: Vec<_> = name.encode_wide().collect();
        joined_lossy_units("prefix/", &units).unwrap()
    };
    actual.assert_owner_locked();
    let equal = actual.expose().unwrap() == expected;
    assert!(equal);
}

#[test]
fn valid_unicode_and_empty_names_keep_original_bytes() {
    for name in ["", "plain", "ä日本語", "😀", "line\ncontrol", "\0"] {
        check(OsStr::new(name));
    }
}

#[cfg(unix)]
#[test]
fn every_byte_and_malformed_sequence_matches_std_lossy_boundaries() {
    use std::os::unix::ffi::OsStrExt;
    for value in 0..=u8::MAX {
        check(OsStr::from_bytes(&[value]));
    }
    for bytes in [
        &b"a\xffb\xc3"[..],
        &b"\xe2\x82\xac\xe2\x82"[..],
        &b"\xed\xa0\x80\xf0\x9f\x98\x80"[..],
        &b"\xf4\x90\x80\x80"[..],
        &b"\xc0\x80\xe0\x80\x80"[..],
    ] {
        check(OsStr::from_bytes(bytes));
    }
    let mut seed = 1_u32;
    for length in 0..128 {
        let bytes: Vec<_> = (0..length)
            .map(|_| {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                seed.to_le_bytes()[0]
            })
            .collect();
        check(OsStr::from_bytes(&bytes));
    }
}

#[cfg(windows)]
#[test]
fn unpaired_and_paired_surrogates_match_os_lossy_not_utf8_byte_replacement() {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt};
    for units in [
        &[0xd800][..],
        &[0xdc00][..],
        &[0xd800, 0xdc00][..],
        &[0xd800, 65, 0xdbff, 0xdfff, 0xdc00][..],
        &[0xd800, 0xd800, 0xdc00, 0xdc00][..],
    ] {
        check(&OsString::from_wide(units));
    }
    for unit in 0xd800..=0xdfff {
        check(&OsString::from_wide(&[65, unit, 66]));
    }
}
