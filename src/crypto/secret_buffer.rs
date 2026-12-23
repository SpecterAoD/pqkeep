//! DE: Fester, typisierter Secret-Puffer; Sperre vor Benutzung, Löschen vor Entsperren.
//! EN: Fixed typed secret buffer; lock before use, wipe before unlocking.

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::secret_state::SecretState;
use crate::hardening::memlock::{self, LockError, LockedRange};

/// Fixed-size buffer whose pages stay locked until its content is wiped. It never reallocates.
pub struct SecretBuffer<T: Zeroize> {
    inner: Vec<T>,
    lock: Option<LockedRange>,
}

impl<T: Zeroize> SecretBuffer<T> {
    /// Locks the allocation of `inner` without copying it; on failure it is wiped.
    ///
    /// # Errors
    /// [`LockError`] if the pages cannot be locked completely.
    pub fn new(mut inner: Vec<T>) -> Result<Self, LockError> {
        let lock = Self::lock_allocation(&mut inner)?;
        Ok(Self {
            inner,
            lock: Some(lock),
        })
    }

    fn lock_allocation(inner: &mut Vec<T>) -> Result<LockedRange, LockError> {
        let bytes = inner
            .capacity()
            .checked_mul(size_of::<T>())
            .ok_or(LockError)?;
        let lock = memlock::lock_range(inner.as_ptr().addr(), bytes);
        if !lock.complete(inner.as_ptr().addr(), bytes) {
            inner.zeroize();
            inner.spare_capacity_mut().zeroize();
            return Err(LockError);
        }
        Ok(lock)
    }

    /// Read access to the elements. Do not log.
    #[must_use]
    pub fn expose(&self) -> &[T] {
        &self.inner
    }

    /// Write access to the locked elements.
    pub fn expose_mut(&mut self) -> &mut [T] {
        &mut self.inner
    }

    /// Appends within the reserved capacity.
    ///
    /// # Errors
    /// [`LockError`] if the capacity is used up; `value` is then wiped.
    pub fn push_preallocated(&mut self, mut value: T) -> Result<(), LockError> {
        if self.inner.len() == self.inner.capacity() {
            value.zeroize();
            return Err(LockError);
        }
        self.inner.push(value);
        Ok(())
    }

    /// Shortens the buffer and wipes the removed elements without reallocating.
    pub fn truncate(&mut self, len: usize) {
        if len < self.inner.len() {
            self.inner[len..].iter_mut().for_each(Zeroize::zeroize);
            self.inner.truncate(len);
        }
    }

    // DE: Der Aufrufer hält den Descriptor bereits im gesperrten SecretState.
    // EN: The caller already holds the descriptor in a locked SecretState.
    pub(super) fn reserve_empty(&mut self, len: usize) -> Result<(), LockError> {
        if self.inner.capacity() != 0 {
            return Err(LockError);
        }
        self.inner.try_reserve_exact(len).map_err(|_| LockError)?;
        match Self::lock_allocation(&mut self.inner) {
            Ok(lock) => self.lock = Some(lock),
            Err(error) => {
                // DE: Helper hat vor Unlock gelöscht; erst danach Allokation freigeben.
                // EN: Helper wiped before unlocking; only now release the allocation.
                self.inner = Vec::new();
                return Err(error);
            }
        }
        Ok(())
    }

    pub(super) fn adopt_locked(&mut self, mut bytes: Vec<T>) -> Result<(), LockError> {
        if self.inner.capacity() != 0 {
            bytes.zeroize();
            bytes.spare_capacity_mut().zeroize();
            return Err(LockError);
        }
        let lock = Self::lock_allocation(&mut bytes)?;
        self.inner = bytes;
        self.lock = Some(lock);
        Ok(())
    }
}

impl<T: Zeroize + Default> SecretBuffer<T> {
    pub(super) fn initialize_defaults(&mut self, len: usize) -> Result<(), LockError> {
        self.reserve_empty(len)?;
        self.inner.resize_with(len, T::default);
        Ok(())
    }
}

impl<T: Zeroize> SecretBuffer<T> {
    pub(super) fn prepare_state() -> Result<SecretState<Self>, LockError> {
        SecretState::new(Self::new(Vec::new())?)
    }

    // DE: Quelle nur ausleihen; keinen zusätzlichen privaten Vec-Descriptor bewegen.
    // EN: Borrow the source; do not move another private Vec descriptor.
    pub(super) fn prepare_state_or_wipe(
        source: &mut Vec<T>,
    ) -> Result<SecretState<Self>, LockError> {
        let state = Self::prepare_state();
        if state.is_err() {
            source.zeroize();
            source.spare_capacity_mut().zeroize();
        }
        state
    }
}

impl SecretBuffer<u8> {
    pub(super) fn initialize_zeroed(&mut self, len: usize) -> Result<(), LockError> {
        self.initialize_defaults(len)
    }
}

// `Drop` below wipes the elements and then the full former allocation, for every `T: Zeroize`.
impl<T: Zeroize> ZeroizeOnDrop for SecretBuffer<T> {}

impl<T: Zeroize> Zeroize for SecretBuffer<T> {
    fn zeroize(&mut self) {
        self.inner.zeroize();
        // DE: Erst Owner zerstören, dann sämtliche früheren Datensatzbytes löschen.
        // EN: Destroy owners first, then wipe all previously occupied record bytes.
        self.inner.spare_capacity_mut().zeroize();
    }
}

impl<T: Zeroize> Drop for SecretBuffer<T> {
    fn drop(&mut self) {
        self.zeroize();
        self.lock.take();
    }
}
