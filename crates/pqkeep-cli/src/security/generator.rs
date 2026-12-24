//! Passphrase generator: OS CSPRNG, rejection sampling without modulo bias,
//! printable ASCII. A candidate that lacks a character class or fails the check
//! is discarded entirely and redrawn, keeping the distribution uniform over all
//! valid passphrases.

use crate::crypto::SecretBytes;

use super::entropy::formula_bits;
use super::{CheckError, MIN_BITS, Passphrase, StrongPassphrase};
use crate::crypto::rng;
use crate::{Error, Result};

#[cfg(test)]
#[path = "generator_tests.rs"]
mod generator_tests;

/// Default length (≈ 210 bits).
pub const DEFAULT_LEN: usize = 32;
/// Minimum length: even without ambiguous characters (85 characters) ≈ 154 bits ≥ 128 bits.
pub const MIN_LEN: usize = 24;
/// Maximum length.
pub const MAX_LEN: usize = 256;
/// Ambiguous characters.
pub const AMBIGUOUS: &str = "0O1lI|`'\"";
/// Maximum number of attempts (practically never reached).
const MAX_ATTEMPTS: usize = 1000;

/// Generator options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// Length in characters (24–256).
    pub length: usize,
    /// Omit ambiguous characters.
    pub exclude_ambiguous: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            length: DEFAULT_LEN,
            exclude_ambiguous: false,
        }
    }
}

impl Options {
    /// Alphabet in use.
    #[must_use]
    pub fn alphabet(&self) -> Vec<char> {
        ('!'..='~')
            .filter(|c| !(self.exclude_ambiguous && AMBIGUOUS.contains(*c)))
            .collect()
    }

    /// Entropy per formula log2(alphabet) × length (display value).
    #[must_use]
    pub fn entropy_bits(&self) -> f64 {
        formula_bits(self.alphabet().len(), self.length)
    }
}

/// Maps a random byte uniformly onto `0..n` or rejects it.
pub(crate) fn uniform_index(byte: u8, n: usize) -> Option<usize> {
    if n == 0 || n > 256 {
        return None;
    }
    let limit = 256 - 256 % n;
    let b = usize::from(byte);
    (b < limit).then_some(b % n)
}

/// Smallest length that reliably reaches `min_bits` in the check (128 → 24, 192 → 36,
/// 256 → 48). The check estimates more conservatively than the formula (random letter runs count
/// as words), hence 16 bits per 3 characters.
#[must_use]
pub fn min_len(min_bits: u32) -> usize {
    let needed = usize::try_from(min_bits)
        .unwrap_or(usize::MAX)
        .saturating_mul(3)
        / 16;
    needed.max(MIN_LEN)
}

/// Generates a strong passphrase (at least 128 bits).
///
/// # Errors
/// As [`generate_with`].
pub fn generate(options: &Options) -> Result<StrongPassphrase> {
    generate_with(options, MIN_BITS)
}

/// Generates a passphrase that passes the check with `min_bits`.
///
/// # Errors
/// [`Error::InvalidInput`] (length outside [`min_len`]..=256),
/// [`Error::Rng`], [`Error::Crypto`] (no valid passphrase
/// after many attempts).
pub fn generate_with(options: &Options, min_bits: u32) -> Result<StrongPassphrase> {
    if !(min_len(min_bits)..=MAX_LEN).contains(&options.length) {
        return Err(Error::InvalidInput { field: "length" });
    }
    let alphabet = options.alphabet();
    for _ in 0..MAX_ATTEMPTS {
        let candidate = draw(&alphabet, options.length)?;
        let text = std::str::from_utf8(candidate.expose()).map_err(|_| Error::Crypto)?;
        let passphrase = Passphrase::new(text)?;
        match StrongPassphrase::with_min_bits(passphrase, min_bits) {
            Ok(strong) => return Ok(strong),
            Err(CheckError::Rejected(_)) => {}
            Err(CheckError::Failed(error)) => return Err(error),
        }
    }
    Err(Error::Crypto)
}

/// Draws `length` characters uniformly from `alphabet`.
fn draw(alphabet: &[char], length: usize) -> Result<SecretBytes> {
    let mut out = SecretBytes::zeroed(length)?;
    let mut pool = SecretBytes::zeroed(64)?;
    let mut filled = 0;
    while filled < length {
        rng::fill(pool.expose_mut())?;
        for &byte in pool.expose() {
            if filled == length {
                break;
            }
            if let Some(i) = uniform_index(byte, alphabet.len()) {
                out.expose_mut()[filled] =
                    u8::try_from(u32::from(alphabet[i])).map_err(|_| Error::Crypto)?;
                filled += 1;
            }
        }
    }
    Ok(out)
}
