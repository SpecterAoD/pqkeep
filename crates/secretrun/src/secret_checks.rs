//! Live lock checks for tests, here and in crates that store their secrets in these buffers.

use super::SecretBytes;
use crate::locked_owner_test_support::locked;

impl SecretBytes {
    /// Asserts that the record and the first and last byte lie in locked pages.
    pub fn assert_metadata_locked(&self) {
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
