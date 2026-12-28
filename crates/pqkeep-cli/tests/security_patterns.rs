//! Patterns: repetitions, sequences, keyboard rows, blocklist (incl. leetspeak).

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use pqkeep_cli::security::Reason;

/// Strong, pattern-free base.
const BASE: &str = "Bm7#qLx2!Vp9$Kd4Rw8&Zt3?Hy6";

fn reasons(text: &str) -> Vec<Reason> {
    pqkeep_cli::security::assess(&common::passphrase(text))
        .unwrap()
        .reasons
}

fn assert_reason(insert: &str, reason: Reason) {
    let text = format!("{BASE}{insert}");
    let found = reasons(&text);
    assert!(found.contains(&reason), "{insert}: {found:?}");
}

#[test]
fn base_has_no_patterns() {
    assert!(reasons(BASE).is_empty(), "{:?}", reasons(BASE));
}

#[test]
fn repetitions() {
    for insert in ["aaaa", "1111", "!!!!", "AaAa", "ääää"] {
        assert_reason(insert, Reason::Repetition);
    }
    assert!(!reasons(&format!("{BASE}aaa")).contains(&Reason::Repetition));
}

#[test]
fn sequences() {
    for insert in ["1234", "abcd", "dcba", "9876", "WXYZ", "mnop"] {
        assert_reason(insert, Reason::Sequence);
    }
    for harmless in ["abce", "aceg", "1357"] {
        let found = reasons(&format!("{BASE}{harmless}"));
        assert!(!found.contains(&Reason::Sequence), "{harmless}: {found:?}");
    }
}

/// The character at the turning point belongs to both directions (#397).
#[test]
fn sequences_after_a_change_of_direction() {
    for insert in ["babcd", "cdcba", "212345", "xyxwv"] {
        assert_reason(insert, Reason::Sequence);
    }
    for harmless in ["abab", "abcba", "121232"] {
        let found = reasons(&format!("{BASE}{harmless}"));
        assert!(!found.contains(&Reason::Sequence), "{harmless}: {found:?}");
    }
}

#[test]
fn keyboard_rows() {
    for insert in ["qwer", "wert", "trewq", "yxcv", "zxcv", "hjkl", "ölkj"] {
        assert_reason(insert, Reason::KeyboardPattern);
    }
}

#[test]
fn blocklisted_words_dominating() {
    for text in [
        "Passwort#2O26!x",
        "P@ssw0rt#Kq7Lm",
        "Sommer!Winter7X",
        "I1oveYou&Schatz9",
    ] {
        let found = reasons(text);
        assert!(found.contains(&Reason::Blocklisted), "{text}: {found:?}");
    }
}

#[test]
fn short_common_word_in_long_sentence_is_tolerated() {
    // "Test" is less than a third: no rejection, only a deduction.
    let text = "Mein Test: 7 Kühe, 3 Pferde & Hund laufen über die weite Wiese am See!";
    let a = pqkeep_cli::security::assess(&common::passphrase(text)).unwrap();
    assert!(!a.reasons.contains(&Reason::Blocklisted), "{:?}", a.reasons);
    assert!(a.is_strong(), "{:?}", a.reasons);
}

#[test]
fn patterns_do_not_add_entropy() {
    // Pattern characters do not count – same pool, same bits.
    let base = pqkeep_cli::security::assess(&common::passphrase(BASE))
        .unwrap()
        .entropy_bits;
    for insert in ["aaaa", "abcd", "qwer"] {
        let more = pqkeep_cli::security::assess(&common::passphrase(&format!("{BASE}{insert}")))
            .unwrap()
            .entropy_bits;
        assert!((more - base).abs() < 1e-9, "{insert}: {more} vs {base}");
    }
}
