//! Mandatory rules: each rejection with reason, several reasons, strong
//! passphrases, messages. Weak example values only as negative test data.

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use pqkeep_cli::Error;
use pqkeep_cli::passphrase::Passphrase;
use pqkeep_cli::security::{CheckError, MAX_CHARS, Reason, StrongPassphrase};

/// Pattern-free examples with all classes.
const STRONG: [&str; 3] = [
    "Bm7#qLx2!Vp9$Kd4Rw8&Zt3?Hy6",
    "Grüne Wiese, 7 Kühe & 3 Pferde am Bach unter der alten Linde!",
    "zH8%rN2^eQ6*uJ4(wTb5)mX7@",
];

fn reasons(text: &str) -> Vec<Reason> {
    pqkeep_cli::security::assess(&common::passphrase(text))
        .unwrap()
        .reasons
}

#[test]
fn strong_examples_accepted() {
    for text in STRONG {
        let a = pqkeep_cli::security::assess(&common::passphrase(text)).unwrap();
        assert!(a.is_strong(), "{text}: {:?}", a.reasons);
        assert!(StrongPassphrase::try_from(common::passphrase(text)).is_ok());
    }
}

#[test]
fn too_short_reports_length() {
    assert!(reasons("Ab1!").contains(&Reason::TooShort { chars: 4 }));
    assert!(
        !reasons(STRONG[0])
            .iter()
            .any(|r| matches!(r, Reason::TooShort { .. }))
    );
}

#[test]
fn too_long_rejected_with_reason() {
    let text: String = STRONG[0].chars().cycle().take(MAX_CHARS + 1).collect();
    assert!(reasons(&text).contains(&Reason::TooLong {
        chars: MAX_CHARS + 1
    }));
    let ok: String = STRONG[0].chars().cycle().take(MAX_CHARS).collect();
    assert!(
        !reasons(&ok)
            .iter()
            .any(|r| matches!(r, Reason::TooLong { .. }))
    );
}

#[test]
fn each_missing_class_reported() {
    let base = STRONG[0];
    let cases = [
        (base.to_uppercase(), Reason::MissingLowercase),
        (base.to_lowercase(), Reason::MissingUppercase),
        (
            base.replace(|c: char| c.is_ascii_digit(), "w"),
            Reason::MissingDigit,
        ),
        (
            base.replace(|c: char| !c.is_alphanumeric(), "k"),
            Reason::MissingSpecial,
        ),
    ];
    for (text, reason) in cases {
        let found = reasons(&text);
        assert!(found.contains(&reason), "{text}: {found:?}");
    }
}

#[test]
fn control_characters_rejected() {
    for ctrl in ['\u{7}', '\n', '\t', '\u{1b}'] {
        let text = format!("{}{ctrl}", STRONG[0]);
        assert!(
            reasons(&text).contains(&Reason::ControlCharacter),
            "{ctrl:?}"
        );
    }
}

#[test]
fn all_reasons_reported_at_once() {
    let found = reasons("aaaa");
    for expected in [
        Reason::TooShort { chars: 4 },
        Reason::MissingUppercase,
        Reason::MissingDigit,
        Reason::MissingSpecial,
        Reason::Repetition,
    ] {
        assert!(found.contains(&expected), "{expected:?} in {found:?}");
    }
    assert!(found.iter().any(|r| matches!(r, Reason::LowEntropy { .. })));
}

#[test]
fn rejection_converts_and_displays() {
    // test-secret: check-input: weak on purpose, must be refused
    let error = StrongPassphrase::try_from(common::passphrase("aaaa"))
        .err()
        .unwrap();
    let rejection = match &error {
        CheckError::Rejected(rejection) => Some(rejection),
        CheckError::Failed(_) => None,
    }
    .unwrap();
    let text = error.to_string();
    assert!(text.contains("rejected"));
    assert_eq!(text.lines().count(), rejection.reasons.len() + 1);
    assert_eq!(Error::from(error), Error::WeakPassphrase);
}

#[test]
fn messages_are_distinct() {
    let all = [
        Reason::TooShort { chars: 3 },
        Reason::TooLong { chars: 2000 },
        Reason::MissingLowercase,
        Reason::MissingUppercase,
        Reason::MissingDigit,
        Reason::MissingSpecial,
        Reason::ControlCharacter,
        Reason::Repetition,
        Reason::Sequence,
        Reason::KeyboardPattern,
        Reason::Blocklisted,
        Reason::DictionaryWords,
        Reason::LowEntropy { bits: 42, min: 128 },
    ];
    let mut texts: Vec<_> = all.iter().map(ToString::to_string).collect();
    assert!(texts.iter().all(|text| !text.is_empty()));
    texts.sort();
    texts.dedup();
    assert_eq!(texts.len(), all.len());
}

#[test]
fn empty_and_oversized_input_rejected() {
    let field = Error::InvalidInput {
        field: "passphrase",
    };
    assert_eq!(Passphrase::new("").err(), Some(field.clone()));
    let huge = "x".repeat(pqkeep_cli::passphrase::INPUT_LIMIT_CHARS + 1);
    assert_eq!(Passphrase::new(&huge).err(), Some(field));
}
