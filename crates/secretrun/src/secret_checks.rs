//! Live lock checks for tests, against our own page count and the kernel.

use super::SecretBytes;
use crate::{locked_memory, memlock};

pub(crate) fn locked<T: ?Sized>(value: &T) {
    let len = size_of_val(value);
    if len > 0 {
        let base = std::ptr::from_ref(value).addr();
        assert!(memlock::is_locked(base) && memlock::is_locked(base + len - 1));
    }
    locked_memory::locked(value);
}

impl SecretBytes {
    /// Asserts that the record and the first and last byte lie in locked pages.
    pub(crate) fn assert_metadata_locked(&self) {
        locked(self.inner.get());
        for byte in self
            .expose()
            .first()
            .into_iter()
            .chain(self.expose().last())
        {
            locked(byte);
        }
    }
}
