//! Passphrase of a key file: Unicode normalisation (NFKC) in locked memory. The strength is checked by
//! the caller.

mod normalize;

use crate::crypto::SecretBytes;
use crate::{Error, Result};

/// Hard limit on input (protection against very large inputs). A strength check may refuse earlier.
pub const INPUT_LIMIT_CHARS: usize = 4096;

/// NFKC-normalised passphrase (UTF-8), zeroed on drop.
/// No `Debug`, `Clone` or `Display`.
pub struct Passphrase {
    bytes: SecretBytes,
}

impl Passphrase {
    /// Normalises (NFKC) and takes the input. Equal passphrases thus give the same bytes on every system.
    ///
    /// # Errors
    /// [`Error::InvalidInput`] if empty or too long.
    pub fn new(input: &str) -> Result<Self> {
        // Determine the exact size up front so that growing leaves no
        // un-zeroed copies behind in freed memory.
        // Reject oversized input before the (more expensive) normalisation.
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
        Ok(Self { bytes: normalized })
    }

    /// Buffer with the normalised UTF-8 bytes (for key derivation).
    pub(crate) fn bytes(&self) -> &SecretBytes {
        &self.bytes
    }

    /// Normalised UTF-8 bytes. Do not log!
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.bytes.expose()
    }

    /// Normalised text, e.g. to display a generated passphrase on explicit
    /// request. Do not log!
    #[must_use]
    pub fn expose_str(&self) -> &str {
        // Constructed exclusively from UTF-8 characters.
        std::str::from_utf8(self.bytes.expose()).unwrap_or_default()
    }
}

/// Passphrase for protecting a key. The key container does not check the strength; a caller passes either a
/// type of its own for checked passphrases or, visibly, an [`UncheckedPassphrase`].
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
