//! Passphrase strength (G1): minimum 128 bits, `--min-bits` (128–256), `pqkeep passphrase 40`
//! as short form, default length 32, minimum length 24, rating in the output.

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use pqkeep_cli::security::generator::{self, MIN_LEN, Options};
use pqkeep_cli::security::{CheckError, Reason, StrongPassphrase};

/// Passphrase rated between 128 and 158 bits: 24 characters of at most log2(95) bits each.
fn pass_below_160() -> String {
    let options = Options {
        length: MIN_LEN,
        exclude_ambiguous: false,
    };
    let pass = generator::generate(&options).unwrap();
    pass.as_ref().expose_str().to_owned()
}

fn run(args: &[&str], stdin: &str) -> (i32, String, String) {
    let dir = tempfile::tempdir().unwrap();
    common::pqkeep(args, stdin, dir.path())
}

#[test]
fn library_minimum_is_128_and_can_be_raised() {
    // test-secret: check-input: 16 characters, below 128 bits on purpose
    let weak = || common::passphrase("Bm7#qLx2!Vp9$Kd4");
    let reasons = pqkeep_cli::security::assess(&weak()).unwrap().reasons;
    assert!(
        reasons
            .iter()
            .any(|r| matches!(r, Reason::LowEntropy { min: 128, .. })),
        "{reasons:?}"
    );
    let pass = pass_below_160();
    assert!(StrongPassphrase::try_from(common::passphrase(&pass)).is_ok());
    let raised = StrongPassphrase::with_min_bits(common::passphrase(&pass), 200);
    let rejection = match raised.err() {
        Some(CheckError::Rejected(rejection)) => Some(rejection),
        _ => None,
    }
    .unwrap();
    assert!(
        rejection
            .reasons
            .iter()
            .any(|r| matches!(r, Reason::LowEntropy { min: 200, .. }))
    );
    // Values below 128 do not lower it.
    let lowered = StrongPassphrase::with_min_bits(weak(), 80);
    assert!(lowered.is_err());
}

#[test]
fn validate_shows_rating_and_honours_min_bits() {
    let input = format!("{}\n", pass_below_160());
    let (code, out, _) = run(&["validate", "--passphrase-stdin"], &input);
    assert_eq!(code, 0);
    assert!(out.contains("good (≥ 128 bits"), "{out}");
    let (code, _, err) = run(
        &["validate", "--passphrase-stdin", "--min-bits", "200"],
        &input,
    );
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("at least 200 bits"), "{err}");
    for bad in ["127", "257", "abc"] {
        let (code, _, _) = run(
            &["validate", "--passphrase-stdin", "--min-bits", bad],
            &input,
        );
        assert_eq!(code, 2, "{bad}");
    }
}

#[test]
fn passphrase_short_form_default_and_limits() {
    let (code, out, err) = run(&["passphrase"], "");
    assert_eq!(code, 0);
    assert_eq!(out.trim_end().chars().count(), 32);
    assert!(
        err.contains("≥ 128 bits") || err.contains("very strong"),
        "{err}"
    );
    let (code, out, _) = run(&["passphrase", "40"], "");
    assert_eq!(code, 0);
    assert_eq!(out.trim_end().chars().count(), 40);
    let (code, out, _) = run(&["passphrase", "--length", "24", "--no-ambiguous"], "");
    assert_eq!(code, 0);
    assert_eq!(out.trim_end().chars().count(), 24);
    assert_ne!(run(&["passphrase", "20"], "").0, 0, "below 24");
    assert_eq!(run(&["passphrase", "40", "-l", "30"], "").0, 2, "both");
}

#[test]
fn keygen_respects_min_bits() {
    let dir = tempfile::tempdir().unwrap();
    let input = format!("{}\n", pass_below_160());
    let keygen = |kind: &str, extra: &[&str]| {
        let base = [kind, "keygen", "--name", "A", "--out", "k.json"];
        let args = [&base[..], &["--passphrase-stdin"], extra].concat();
        common::pqkeep(&args, &input, dir.path()).0
    };
    assert_eq!(keygen("age", &["--min-bits", "200"]), 4);
    assert_eq!(keygen("pgp", &["--min-bits", "160"]), 4);
    assert!(!dir.path().join("k.json").exists());
    assert_eq!(keygen("age", &[]), 0);
}

#[test]
fn generator_honours_min_bits() {
    // Too short for 192 bits.
    let (code, out, err) = run(&["passphrase", "32", "--min-bits", "192"], "");
    assert_eq!(code, 2, "{err}");
    assert!(out.is_empty() && err.contains("36"), "{err}");
    // Passes the same check.
    for (len, bits) in [("36", "192"), ("48", "256")] {
        let (code, out, err) = run(&["passphrase", len, "--min-bits", bits], "");
        assert_eq!(code, 0, "{err}");
        let args = ["validate", "--passphrase-stdin", "--min-bits", bits];
        assert_eq!(run(&args, &out).0, 0, "{len}/{bits}");
    }
}

#[test]
fn generator_and_validate_show_the_same_strength() {
    let bits = |text: &str| {
        let line = text.lines().find(|l| l.contains("(bits)")).unwrap();
        let digits: String = line.chars().filter(char::is_ascii_digit).take(3).collect();
        digits
    };
    let (code, pass, shown) = run(&["passphrase"], "");
    assert_eq!(code, 0, "{shown}");
    let (code, checked, err) = run(&["validate", "--passphrase-stdin"], &pass);
    assert_eq!(code, 0, "{err}");
    assert_eq!(bits(&shown), bits(&checked), "{shown} / {checked}");
}
