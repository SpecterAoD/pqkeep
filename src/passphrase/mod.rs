//! Passphrase of a key file: Unicode normalisation (NFKC) in locked memory. The strength check is in
//! [`crate::security`].

mod normalize;

use crate::crypto::SecretBytes;
use crate::{Error, Result};

/// DE: Harte Obergrenze beim Einlesen (Schutz vor sehr großen Eingaben). Die
/// Stärkeprüfung lehnt bereits ab [`MAX_CHARS`](crate::security::MAX_CHARS) mit Begründung ab.
/// EN: Hard limit on input (protection against very large inputs). The strength
/// check already rejects above [`MAX_CHARS`](crate::security::MAX_CHARS) with a reason.
pub const INPUT_LIMIT_CHARS: usize = 4096;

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
/// checked [`StrongPassphrase`](crate::security::StrongPassphrase) or, visibly, an [`UncheckedPassphrase`].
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
