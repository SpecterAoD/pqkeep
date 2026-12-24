//! DE: Container für geheime Bytes (Seeds, abgeleitete Schlüssel, Passphrasen).
//! Die Speicherseiten werden gesperrt (kein ungesperrter Fallback) und der Inhalt
//! beim Freigeben überschrieben. Reihenfolge: nullen → entsperren → freigeben.
//! Siehe `docs/en/reference/MEMORY_HARDENING.md`.
//! Bewusst **kein** `Debug`, `Display`, `Clone` oder `Serialize`.
//!
//! EN: Container for secret bytes (seeds, derived keys, passphrases).
//! The memory pages are locked (no unlocked fallback) and the content is
//! overwritten on drop. Order: zero → unlock → free.
//! See `docs/en/reference/MEMORY_HARDENING.md`.
//! Deliberately **no** `Debug`, `Display`, `Clone` or `Serialize`.

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::secret_buffer::SecretBuffer;
use super::secret_state::SecretState;
use crate::memlock::LockError;

/// DE: Geheime Bytefolge, die beim Drop genullt wird.
/// EN: Secret byte sequence that is zeroed on drop.
///
/// DE: Unterstützt weder `Debug` noch `Clone`.
/// EN: Supports neither `Debug` nor `Clone`.
pub struct SecretBytes {
    inner: SecretState<SecretBuffer<u8>>,
}

impl SecretBytes {
    /// DE: Übernimmt ohne Kopie, verweigert ungesperrten Speicher.
    /// EN: Takes ownership without copying; refuses unlocked memory.
    /// # Errors
    /// DE/EN: [`LockError`].
    pub fn new(mut bytes: Vec<u8>) -> Result<Self, LockError> {
        let mut inner = SecretBuffer::prepare_state_or_wipe(&mut bytes)?;
        inner.get_mut().adopt_locked(bytes)?;
        Ok(Self { inner })
    }

    fn prepare() -> Result<Self, LockError> {
        Ok(Self {
            inner: SecretBuffer::prepare_state()?,
        })
    }

    /// DE: Reserviert und sperrt vor dem Schreiben geheimer Daten.
    /// EN: Allocates and locks before writing secret data.
    /// # Errors
    /// DE/EN: [`LockError`].
    pub fn zeroed(len: usize) -> Result<Self, LockError> {
        let mut out = Self::prepare()?;
        out.inner.get_mut().initialize_zeroed(len)?;
        Ok(out)
    }

    /// DE: Existierende Instanzen sind stets vollständig gesperrt.
    /// EN: Existing instances are always fully locked.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        true
    }

    /// DE: Sperrt das Ziel vor dem Kopieren; Quelle bleibt beim Aufrufer.
    /// EN: Locks the destination before copying; caller owns the source.
    /// # Errors
    /// DE/EN: [`LockError`].
    pub fn from_slice(bytes: &[u8]) -> Result<Self, LockError> {
        let mut out = Self::zeroed(bytes.len())?;
        out.expose_mut().copy_from_slice(bytes);
        Ok(out)
    }

    /// DE: Kürzt und löscht den entfernten Teil ohne Reallokation.
    /// EN: Truncates and wipes the removed tail without reallocating.
    pub fn truncate(&mut self, len: usize) {
        self.inner.get_mut().truncate(len);
    }

    /// DE: Lesender Zugriff auf die geheimen Bytes. Nicht loggen!
    /// EN: Read access to the secret bytes. Do not log!
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.inner.get().expose()
    }

    /// DE: Schreibender Zugriff auf den bereits gesperrten Speicher.
    /// EN: Write access to already locked storage.
    pub fn expose_mut(&mut self) -> &mut [u8] {
        self.inner.get_mut().expose_mut()
    }

    /// DE: Länge in Bytes. EN: Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.get().expose().len()
    }

    /// DE: `true`, wenn leer. EN: `true` if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.get().expose().is_empty()
    }
}

impl Zeroize for SecretBytes {
    fn zeroize(&mut self) {
        self.inner.get_mut().zeroize();
    }
}

impl ZeroizeOnDrop for SecretBytes {}

#[cfg(any(test, feature = "test-support"))]
#[path = "secret_checks.rs"]
mod checks;
#[cfg(test)]
#[path = "secret_tests.rs"]
mod tests;
