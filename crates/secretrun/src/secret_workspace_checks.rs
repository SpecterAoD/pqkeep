//! Live lock checks for tests, here and in crates that store their secrets in these buffers.

#![allow(clippy::must_use_candidate)]

use super::{SecretWorkspace, Zeroize};
use crate::locked_owner_test_support::locked;

impl<T: Zeroize> SecretWorkspace<T> {
    /// Asserts that the record and the first and last element lie in locked pages; returns the record address.
    pub fn assert_metadata_locked(&self) -> usize {
        locked(self.inner.get());
        for item in self
            .expose()
            .first()
            .into_iter()
            .chain(self.expose().last())
        {
            locked(item);
        }
        std::ptr::from_ref(self.inner.get()).addr()
    }
}
