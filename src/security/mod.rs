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
mod normalize;
pub mod output;
mod patterns;
mod policy;

pub use entropy::{GENERIC_WORD_BITS, LIST_WORD_BITS, formula_bits};
pub use policy::{
    CheckError, MAX_CHARS, MAX_MIN_BITS, MIN_BITS, MIN_CHARS, MIN_ENTROPY_BITS, Reason, Rejection,
};

use crate::crypto::SecretBytes;
use crate::{Error, Result};

/// DE: Harte Obergrenze beim Einlesen (Schutz vor sehr großen Eingaben). Die
/// Stärkeprüfung lehnt bereits ab [`MAX_CHARS`] mit Begründung ab.
/// EN: Hard limit on input (protection against very large inputs). The strength
/// check already rejects above [`MAX_CHARS`] with a reason.
pub const INPUT_LIMIT_CHARS: usize = 4096;

/// DE: Sprache für Meldungen. EN: Language for messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lang {
    /// Deutsch
    #[default]
    De,
    /// English
    En,
}

/// DE: NFKC-normalisierte Passphrase (UTF-8), wird beim Drop genullt.
/// Kein `Debug`, `Clone` oder `Display`.
/// EN: NFKC-normalised passphrase (UTF-8), zeroed on drop.
/// No `Debug`, `Clone` or `Display`.
pub struct Passphrase {
    bytes: SecretBytes,
    chars: usize,
}

impl Passphrase {
    /// Normalises (NFKC) and takes the input. Equal passphrases thus give the same bytes on every system.
    ///
    /// # Errors
    /// DE/EN: [`Error::InvalidInput`] bei leerer oder zu langer Eingabe / if empty or too long.
    pub fn new(input: &str) -> Result<Self> {
        // DE: Exakte Größe vorab bestimmen, damit beim Wachsen keine ungenullten
        //     Kopien im freigegebenen Speicher zurückbleiben.
        // EN: Determine the exact size up front so that growing leaves no
        //     un-zeroed copies behind in freed memory.
        // DE: Übergroße Eingaben vor der (teureren) Normalisierung abweisen.
        // EN: Reject oversized input before the (more expensive) normalisation.
        if input.len() > INPUT_LIMIT_CHARS * 4 {
            return Err(Error::InvalidInput {
                field: "passphrase",
            });
        }
        let (normalized, chars) = normalize::nfkc(input)?;
        if chars == 0 || chars > INPUT_LIMIT_CHARS {
            return Err(Error::InvalidInput {
                field: "passphrase",
            });
        }
        Ok(Self {
            bytes: normalized,
            chars,
        })
    }

    /// DE: Wie [`Passphrase::new`], nullt danach die übergebene Eingabe.
    /// EN: Like [`Passphrase::new`], then zeroes the given input.
    ///
    /// # Errors
    /// DE/EN: siehe / see [`Passphrase::new`].
    pub fn from_string(input: String) -> Result<Self> {
        let input = SecretBytes::new(input.into_bytes())?;
        let text = std::str::from_utf8(input.expose()).map_err(|_| Error::Crypto)?;
        Self::new(text)
    }

    /// DE: Normalisierte UTF-8-Bytes (für die Schlüsselableitung). Nicht loggen!
    /// EN: Normalised UTF-8 bytes (for key derivation). Do not log!
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.bytes.expose()
    }

    /// DE: Anzahl Unicode-Zeichen nach NFKC. EN: Number of Unicode characters after NFKC.
    #[must_use]
    pub fn char_count(&self) -> usize {
        self.chars
    }

    /// DE: Normalisierter Text, z. B. zur Anzeige einer erzeugten Passphrase auf
    /// ausdrücklichen Wunsch. Nicht loggen!
    /// EN: Normalised text, e.g. to display a generated passphrase on explicit
    /// request. Do not log!
    #[must_use]
    pub fn expose_str(&self) -> &str {
        // DE: Wird ausschließlich aus UTF-8-Zeichen aufgebaut.
        // EN: Constructed exclusively from UTF-8 characters.
        std::str::from_utf8(self.bytes.expose()).unwrap_or_default()
    }
}

/// Passphrase for protecting a key. The key container does not check the strength; a caller passes either a
/// checked [`StrongPassphrase`] or, visibly, an [`UncheckedPassphrase`].
pub trait NewPassphrase {
    /// The normalised passphrase.
    fn passphrase(&self) -> &Passphrase;
}

/// Passphrase whose strength was **not** checked; the caller is responsible for it.
pub struct UncheckedPassphrase<'a>(pub &'a Passphrase);

impl NewPassphrase for UncheckedPassphrase<'_> {
    fn passphrase(&self) -> &Passphrase {
        self.0
    }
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
