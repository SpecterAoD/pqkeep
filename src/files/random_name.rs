//! DE: Zufällige äußere Dateinamen (#315): 128 Bit aus dem CSPRNG als 26 Zeichen Base32
//! (Kleinbuchstaben, ohne Auffüllung) plus `.pqkf`. Der Originalname steht ohnehin verschlüsselt im
//! Archiv; kein Formatwechsel.
//! EN: Random outer file names (#315): 128 bits from the CSPRNG as 26 base32 characters (lower
//! case, no padding) plus `.pqkf`. The original name is stored encrypted in the archive anyway;
//! no format change.

use std::path::{Path, PathBuf};

use super::{ConfidentialText, EXTENSION};
use crate::crypto::rng;
use crate::crypto::{SecretBytes, secret_state::SecretState};
use crate::{Error, Result};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// DE: Länge des zufälligen Teils. EN: Length of the random part.
pub const RANDOM_NAME_LEN: usize = 26;

/// DE: Base32-Alphabet nach RFC 4648, kleingeschrieben. EN: RFC 4648 base32 alphabet, lower case.
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// DE: Versuche, bis ein freier Name gefunden ist (Kollision praktisch ausgeschlossen).
/// EN: Attempts until a free name is found (a collision is practically impossible).
const ATTEMPTS: usize = 8;

struct NameState {
    entropy: [u8; 16],
    accumulator: u32,
    bits: u32,
    cursor: usize,
    output: Option<SecretBytes>,
}
impl Zeroize for NameState {
    fn zeroize(&mut self) {
        self.entropy.zeroize();
        self.accumulator.zeroize();
        self.bits.zeroize();
        self.cursor.zeroize();
        self.output = None;
    }
}
impl Drop for NameState {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for NameState {}

impl NameState {
    fn empty() -> Result<SecretState<Self>> {
        SecretState::new(Self {
            entropy: [0; 16],
            accumulator: 0,
            bits: 0,
            cursor: 0,
            output: None,
        })
    }

    fn digit(&mut self, index: usize) -> Result<()> {
        let output = self.output.as_mut().ok_or(Error::Crypto)?;
        *output
            .expose_mut()
            .get_mut(self.cursor)
            .ok_or(Error::Crypto)? = ALPHABET[index];
        self.cursor += 1;
        Ok(())
    }

    fn encode(&mut self) -> Result<()> {
        self.output = Some(SecretBytes::zeroed(RANDOM_NAME_LEN + 1 + EXTENSION.len())?);
        for index in 0..self.entropy.len() {
            self.accumulator = (self.accumulator << 8) | u32::from(self.entropy[index]);
            self.bits += 8;
            while self.bits >= 5 {
                self.bits -= 5;
                self.digit(((self.accumulator >> self.bits) & 31) as usize)?;
            }
        }
        if self.bits > 0 {
            self.digit(((self.accumulator << (5 - self.bits)) & 31) as usize)?;
        }
        let output = self.output.as_mut().ok_or(Error::Crypto)?.expose_mut();
        output[RANDOM_NAME_LEN] = b'.';
        output[RANDOM_NAME_LEN + 1..].copy_from_slice(EXTENSION.as_bytes());
        Ok(())
    }
}

/// DE: Zufallsname direkt in vorab gesperrten Entropie-/Ziffern-/Ausgabespeicher schreiben.
/// EN: Write a random name directly into prelocked entropy/base32/output storage.
/// # Errors
/// DE/EN: [`Error::Rng`], [`Error::MemoryLock`].
pub fn random_name() -> Result<ConfidentialText> {
    let mut owner = NameState::empty()?;
    #[cfg(test)]
    tests::name_record(owner.get());
    let state = owner.get_mut();
    rng::fill(&mut state.entropy)?;
    state.encode()?;
    #[cfg(test)]
    tests::name_record(state);
    ConfidentialText::from_locked(state.output.take().ok_or(Error::Crypto)?)
}

/// DE: Hat `name` die Form eines zufälligen Namens? Dann stellt `decrypt` den Originalnamen
/// aus dem Archiv her (ohne `--out`).
/// EN: Does `name` look like a random name? Then `decrypt` restores the original name from the
/// archive (without `--out`).
#[must_use]
pub fn is_random_name(name: &str) -> bool {
    name.strip_suffix(EXTENSION)
        .and_then(|s| s.strip_suffix('.'))
        .is_some_and(|stem| {
            stem.len() == RANDOM_NAME_LEN && stem.bytes().all(|b| ALPHABET.contains(&b))
        })
}

/// DE: Freier zufälliger Zielpfad in `dir` (`dir` leer = aktueller Ordner).
/// EN: Free random target path in `dir` (empty `dir` = current directory).
///
/// # Errors
/// DE/EN: [`Error::Rng`], [`Error::MemoryLock`]; [`Error::Io`] für Metadatenfehler oder
/// `AlreadyExists`, wenn kein freier Name gefunden wurde / for metadata errors or exhaustion.
pub fn random_target(dir: &Path) -> Result<PathBuf> {
    for _ in 0..ATTEMPTS {
        let name = random_name()?;
        let path = dir.join(name.expose()?);
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(path),
            Err(error) => return Err(error.into()),
        }
    }
    Err(Error::Io(std::io::ErrorKind::AlreadyExists))
}

#[cfg(test)]
#[path = "random_name_tests.rs"]
mod tests;
