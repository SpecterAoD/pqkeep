//! Mandatory rules: each rejection with reason, several reasons, strong
//! passphrases, messages. Weak example values only as negative test data.

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use pqkeep_cli::Error;
use pqkeep_cli::passphrase::Passphrase;
use pqkeep_cli::security::{CheckError, MAX_CHARS, Reason, StrongPassphrase};

/// Pattern-free examples.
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

/// NIST SP 800-63B, 3.1.1.2: no mixture of character types is demanded; length and estimate still decide.
#[test]
fn no_mixture_of_character_types_is_demanded() {
    for text in [
        "kaffee tasse wolke garten fenster brot lampe regen stuhl insel vogel baum",
        "kaffeetassewolkegartenfensterbrotlamperegenstuhlinselvogelbaumtreppekellerfluss",
        "BMQ LVP KDW ZHX RNJ TCG FSK QWM ZTR",
        "8302975164072938615940382716059283740615",
    ] {
        assert_eq!(reasons(text), [], "{text}");
    }
    // An unbroken run of letters counts like words, even if it is random.
    let run = reasons("BMQLVPKDWZHXRNJTCGFSKQWMZTRVXBPLDGHNRKFS");
    let low = |r: &Reason| matches!(r, Reason::LowEntropy { min: 128, .. });
    assert!(run.iter().any(low), "{run:?}");
    // All four types do not make up for length or strength.
    let short = reasons("Bm7#qLx2!Vp9$Kd");
    assert!(short.contains(&Reason::TooShort { chars: 15 }), "{short:?}");
    let weak = reasons("Bm7#qLx2!Vp9$Kd4");
    assert!(weak.iter().any(low), "{weak:?}");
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
    for expected in [Reason::TooShort { chars: 4 }, Reason::Repetition] {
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
