//! DE: Passphrase-Sicherheit: Unicode-Normalisierung (NFKC), Stärkeprüfung mit
//! Begründung, Entropieschätzung und Generator. Ein neuer Schlüssel kann nur mit
//! einer [`StrongPassphrase`] geschützt werden; zum Öffnen genügt eine [`Passphrase`].
//!
//! EN: Passphrase security: Unicode normalisation (NFKC), strength check with
//! reasons, entropy estimate and generator. A new key can only be protected with
//! a [`StrongPassphrase`]; opening only needs a [`Passphrase`].

mod blocklist;
pub mod dictionary;
mod entropy;
pub mod generator;
mod locked;
pub mod output;
mod patterns;
mod policy;

pub use entropy::{GENERIC_WORD_BITS, LIST_WORD_BITS, formula_bits};
pub use policy::{
    CheckError, MAX_CHARS, MAX_MIN_BITS, MIN_BITS, MIN_CHARS, MIN_ENTROPY_BITS, Reason, Rejection,
};

use crate::passphrase::{NewPassphrase, Passphrase};
use crate::{Error, Result};

/// DE: Sprache für Meldungen. EN: Language for messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lang {
    /// Deutsch
    #[default]
    De,
    /// English
    En,
}

/// Assesses the passphrase (all reasons, estimated entropy).
///
/// # Errors
/// [`Error::MemoryLock`] or another failure of the check itself.
pub fn assess(passphrase: &Passphrase) -> Result<Assessment> {
    assess_with(passphrase, MIN_BITS)
}

/// Like [`assess`] with a higher minimum (128–256 bits; smaller values count as 128).
///
/// # Errors
/// As [`assess`].
pub fn assess_with(passphrase: &Passphrase, min_bits: u32) -> Result<Assessment> {
    let min = f64::from(min_bits.min(MAX_MIN_BITS));
    Ok(policy::evaluate(passphrase.expose_str())?.assess(min))
}

/// DE: Ergebnis der Bewertung (enthält keine Geheimnisse).
/// EN: Result of the assessment (contains no secrets).
#[derive(Debug, Clone, PartialEq)]
pub struct Assessment {
    /// DE: Ablehnungsgründe; leer = stark genug. EN: Rejection reasons; empty = strong enough.
    pub reasons: Vec<Reason>,
    /// DE: Geschätzte Entropie in Bit. EN: Estimated entropy in bits.
    pub entropy_bits: f64,
}

impl Assessment {
    /// DE: `true`, wenn keine Gründe vorliegen. EN: `true` if there are no reasons.
    #[must_use]
    pub fn is_strong(&self) -> bool {
        self.reasons.is_empty()
    }
}

/// DE: Passphrase, die alle Regeln erfüllt. Nur über `TryFrom<Passphrase>` erzeugbar;
/// eine ungeprüfte [`Passphrase`] ist kein Ersatz.
/// EN: Passphrase that meets all rules. Only constructible via `TryFrom<Passphrase>`;
/// an unchecked [`Passphrase`] cannot be used in its place.
pub struct StrongPassphrase {
    inner: Passphrase,
    entropy_bits: f64,
}

impl StrongPassphrase {
    /// DE: Geschätzte Entropie in Bit. EN: Estimated entropy in bits.
    #[must_use]
    pub fn entropy_bits(&self) -> f64 {
        self.entropy_bits
    }
}

impl AsRef<Passphrase> for StrongPassphrase {
    fn as_ref(&self) -> &Passphrase {
        &self.inner
    }
}

impl NewPassphrase for StrongPassphrase {
    fn passphrase(&self) -> &Passphrase {
        &self.inner
    }
}

impl From<CheckError> for Error {
    fn from(error: CheckError) -> Self {
        match error {
            CheckError::Rejected(_) => Self::WeakPassphrase,
            CheckError::Failed(error) => error,
        }
    }
}

impl StrongPassphrase {
    /// DE: Prüft mit höherem Mindestwert (z. B. `--min-bits`). EN: Checks with a higher minimum.
    ///
    /// # Errors
    /// [`CheckError::Rejected`] with all reasons; [`CheckError::Failed`] if the check itself failed.
    pub fn with_min_bits(
        passphrase: Passphrase,
        min_bits: u32,
    ) -> std::result::Result<Self, CheckError> {
        let assessment = assess_with(&passphrase, min_bits)?;
        if assessment.is_strong() {
            Ok(Self {
                inner: passphrase,
                entropy_bits: assessment.entropy_bits,
            })
        } else {
            Err(CheckError::Rejected(Rejection {
                reasons: assessment.reasons,
                entropy_bits: assessment.entropy_bits,
            }))
        }
    }
}

impl TryFrom<Passphrase> for StrongPassphrase {
    type Error = CheckError;

    fn try_from(passphrase: Passphrase) -> std::result::Result<Self, CheckError> {
        Self::with_min_bits(passphrase, MIN_BITS)
    }
}
