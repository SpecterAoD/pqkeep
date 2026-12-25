//! Container for secret bytes (seeds, derived keys, passphrases).
//! The memory pages are locked (no unlocked fallback) and the content is
//! overwritten on drop. Order: zero → unlock → free.
//! See `docs/MEMORY_HARDENING.md`.
//! Deliberately **no** `Debug`, `Display`, `Clone` or `Serialize`.

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::secret_buffer::SecretBuffer;
use super::secret_state::SecretState;
use crate::memlock::LockError;

/// Secret byte sequence that is zeroed on drop.
///
/// Supports neither `Debug` nor `Clone`.
pub struct SecretBytes {
    inner: SecretState<SecretBuffer<u8>>,
}

impl SecretBytes {
    /// Takes ownership without copying; refuses unlocked memory. Inside [`run`](crate::run) use [`Self::from_slice`]: a
    /// `Vec` allocated there lies in the heap region and must not outlive the call.
    /// # Errors
    /// [`LockError`].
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

    /// Allocates and locks before writing secret data.
    /// # Errors
    /// [`LockError`].
    pub fn zeroed(len: usize) -> Result<Self, LockError> {
        let mut out = Self::prepare()?;
        out.inner.get_mut().initialize_zeroed(len)?;
        Ok(out)
    }

    /// Existing instances are always fully locked.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        true
    }

    /// Locks the destination before copying; caller owns the source.
    /// # Errors
    /// [`LockError`].
    pub fn from_slice(bytes: &[u8]) -> Result<Self, LockError> {
        let mut out = Self::zeroed(bytes.len())?;
        out.expose_mut().copy_from_slice(bytes);
        Ok(out)
    }

    /// Truncates and wipes the removed tail without reallocating.
    pub fn truncate(&mut self, len: usize) {
        self.inner.get_mut().truncate(len);
    }

    /// Read access to the secret bytes. Do not log!
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.inner.get().expose()
    }

    /// Write access to already locked storage.
    pub fn expose_mut(&mut self) -> &mut [u8] {
        self.inner.get_mut().expose_mut()
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.get().expose().len()
    }

    /// `true` if empty.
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
