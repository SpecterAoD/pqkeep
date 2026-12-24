//! DE: Typisierte Pufferdescriptoren vor privater Geometrie stabil sperren.
//! EN: Stably lock typed buffer descriptors before private geometry is stored.

use super::{secret_buffer::SecretBuffer, secret_state::SecretState};
use crate::memlock::LockError;
use zeroize::Zeroize;

/// Like [`SecretBuffer`], but its own record (address, length) is locked as well.
pub struct SecretWorkspace<T: Zeroize> {
    inner: SecretState<SecretBuffer<T>>,
}

impl<T: Zeroize> SecretWorkspace<T> {
    fn prepare() -> Result<Self, LockError> {
        Ok(Self {
            inner: SecretBuffer::prepare_state()?,
        })
    }

    /// Reserves and locks room for `capacity` elements, still empty.
    ///
    /// # Errors
    /// [`LockError`] if the memory cannot be allocated or locked.
    pub fn with_capacity(capacity: usize) -> Result<Self, LockError> {
        let mut out = Self::prepare()?;
        out.inner.get_mut().reserve_empty(capacity)?;
        Ok(out)
    }

    /// Read access to the elements. Do not log.
    #[must_use]
    pub fn expose(&self) -> &[T] {
        self.inner.get().expose()
    }

    /// Write access to the locked elements.
    pub fn expose_mut(&mut self) -> &mut [T] {
        self.inner.get_mut().expose_mut()
    }

    /// Appends within the reserved capacity.
    ///
    /// # Errors
    /// [`LockError`] if the capacity is used up; `value` is then wiped.
    pub fn push_preallocated(&mut self, value: T) -> Result<(), LockError> {
        self.inner.get_mut().push_preallocated(value)
    }

    /// Shortens the buffer and wipes the removed elements without reallocating.
    pub fn truncate(&mut self, len: usize) {
        self.inner.get_mut().truncate(len);
    }
}

impl<T: Zeroize + Default> SecretWorkspace<T> {
    /// Allocates and locks `len` default elements.
    ///
    /// # Errors
    /// [`LockError`] if the memory cannot be allocated or locked.
    pub fn zeroed(len: usize) -> Result<Self, LockError> {
        let mut out = Self::prepare()?;
        out.inner.get_mut().initialize_defaults(len)?;
        Ok(out)
    }
}

impl<T: Zeroize> Zeroize for SecretWorkspace<T> {
    fn zeroize(&mut self) {
        self.inner.get_mut().zeroize();
    }
}

#[cfg(any(test, feature = "test-support"))]
#[path = "secret_workspace_checks.rs"]
mod checks;
#[cfg(test)]
#[path = "secret_workspace_tests.rs"]
mod tests;
