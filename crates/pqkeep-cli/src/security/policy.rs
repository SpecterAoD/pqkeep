//! Rules for strong passphrases and rejection reasons.

use std::fmt;

use crate::{Error, Result};

use super::{entropy, patterns};

/// Minimum length in Unicode characters.
pub const MIN_CHARS: usize = 16;
/// Maximum length in Unicode characters.
pub const MAX_CHARS: usize = 1024;
/// Minimum estimated entropy (128 bits: even under an idealised Grover attack without
/// Argon2 protection ≥ 64 bits; maintainer decision 2026-11-09).
pub const MIN_ENTROPY_BITS: f64 = 128.0;
/// Minimum as whole bits.
pub const MIN_BITS: u32 = 128;
/// Highest selectable minimum (`--min-bits`).
pub const MAX_MIN_BITS: u32 = 256;

/// Reason for rejecting a passphrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reason {
    /// Too short.
    TooShort {
        /// Actual number of characters.
        chars: usize,
    },
    /// Too long.
    TooLong {
        /// Actual number of characters.
        chars: usize,
    },
    /// No lowercase letter.
    MissingLowercase,
    /// No uppercase letter.
    MissingUppercase,
    /// No digit.
    MissingDigit,
    /// No special character.
    MissingSpecial,
    /// Contains control characters.
    ControlCharacter,
    /// Repetition (e.g. "aaaa").
    Repetition,
    /// Sequence (e.g. "1234", "abcd").
    Sequence,
    /// Keyboard pattern (e.g. "qwerty").
    KeyboardPattern,
    /// Contains a common password/pattern.
    Blocklisted,
    /// Consists mostly of words (too few for the required strength).
    DictionaryWords,
    /// Estimated entropy too low.
    LowEntropy {
        /// Estimated bits (rounded down).
        bits: u32,
        /// Required minimum in bits.
        min: u32,
    },
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let min = MIN_CHARS;
        match *self {
            Self::TooShort { chars } => write!(f, "too short: {chars} characters, at least {min}"),
            Self::TooLong { chars } => {
                write!(f, "too long: {chars} characters, at most {MAX_CHARS}")
            }
            Self::MissingLowercase => f.write_str("no lowercase letter"),
            Self::MissingUppercase => f.write_str("no uppercase letter"),
            Self::MissingDigit => f.write_str("no digit"),
            Self::MissingSpecial => f.write_str("no special character (e.g. space or punctuation)"),
            Self::ControlCharacter => f.write_str("contains control characters"),
            Self::Repetition => f.write_str("contains repetitions (e.g. \"aaaa\")"),
            Self::Sequence => f.write_str("contains sequences (e.g. \"1234\", \"abcd\")"),
            Self::KeyboardPattern => f.write_str("contains keyboard patterns (e.g. \"qwerty\")"),
            Self::Blocklisted => f.write_str("contains a commonly used password or word"),
            Self::DictionaryWords => f.write_str(
                "consists mostly of words – use more words (about 10) or random characters",
            ),
            Self::LowEntropy { bits, min } => {
                write!(f, "estimated strength {bits} bits, at least {min} bits")
            }
        }
    }
}

/// Rejection with all reasons (contains no secrets).
#[derive(Debug, Clone, PartialEq)]
pub struct Rejection {
    /// All applicable reasons.
    pub reasons: Vec<Reason>,
    /// Estimated entropy in bits.
    pub entropy_bits: f64,
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "passphrase rejected:")?;
        for reason in &self.reasons {
            write!(f, "\n- {reason}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Rejection {}

/// Why there is no checked passphrase.
#[derive(Debug, Clone, PartialEq)]
pub enum CheckError {
    /// The passphrase is too weak.
    Rejected(Rejection),
    /// The check itself failed, e.g. memory could not be locked; says nothing about the passphrase.
    Failed(Error),
}

impl From<Error> for CheckError {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

impl fmt::Display for CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(rejection) => rejection.fmt(f),
            Self::Failed(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for CheckError {}

/// Predicate for a character class.
pub(super) type CharPred = fn(char) -> bool;

// Evaluate once, fallibly, when constructing the passphrase; retain metadata only.
pub(super) struct Evaluation {
    reasons: Vec<Reason>,
    bits: f64,
    word_model: bool,
}

impl Evaluation {
    pub(super) fn assess(&self, min_bits: f64) -> super::Assessment {
        let min_bits = min_bits.max(MIN_ENTROPY_BITS);
        let mut reasons = self.reasons.clone();
        if self.bits < min_bits && self.word_model {
            reasons.push(Reason::DictionaryWords);
        }
        if self.bits < min_bits {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            reasons.push(Reason::LowEntropy {
                bits: self.bits.floor() as u32,
                min: min_bits.ceil() as u32,
            });
        }
        super::Assessment {
            reasons,
            entropy_bits: self.bits,
        }
    }
}

pub(super) fn evaluate(text: &str) -> Result<Evaluation> {
    let chars = super::locked::chars(text.chars())?;
    let chars = chars.expose();
    let mut reasons = Vec::new();
    if chars.len() < MIN_CHARS {
        reasons.push(Reason::TooShort { chars: chars.len() });
    }
    if chars.len() > MAX_CHARS {
        reasons.push(Reason::TooLong { chars: chars.len() });
    }
    let has = |pred: CharPred| chars.iter().any(|&c| pred(c));
    let checks: [(CharPred, Reason); 4] = [
        (|c| c.is_lowercase(), Reason::MissingLowercase),
        (|c| c.is_uppercase(), Reason::MissingUppercase),
        (|c| c.is_numeric(), Reason::MissingDigit),
        (is_special, Reason::MissingSpecial),
    ];
    for (pred, reason) in checks {
        if !has(pred) {
            reasons.push(reason);
        }
    }
    if has(char::is_control) {
        reasons.push(Reason::ControlCharacter);
    }
    let found = patterns::find(chars)?;
    reasons.extend(found.reasons.iter().copied());
    let low = super::locked::chars(chars.iter().map(|&c| patterns::lower(c)))?;
    let estimate = entropy::estimate(chars, low.expose(), found.marked.expose())?;
    Ok(Evaluation {
        reasons,
        bits: estimate.bits,
        word_model: estimate.word_model,
    })
}

/// Special = neither letter/digit nor control character (incl. space).
pub(super) fn is_special(c: char) -> bool {
    !c.is_alphanumeric() && !c.is_control()
}
