//! Live lock checks for tests.

use super::{SecretWorkspace, Zeroize};
use crate::secret::checks::locked;

impl<T: Zeroize> SecretWorkspace<T> {
    /// Asserts that the record and the first and last element lie in locked pages.
    pub(crate) fn assert_metadata_locked(&self) {
        locked(self.inner.get());
        for item in self
            .expose()
            .first()
            .into_iter()
            .chain(self.expose().last())
        {
            locked(item);
        }
    }
}
