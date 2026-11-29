//! DE: Begrenzte Skip-Arena mit vor Befüllung gesperrten Records und Wachstumscursor.
//! EN: Bounded skip arena with prelocked records and growth cursor.
use super::{ConfidentialText, SkipReason, Skipped, paths::MAX_ENTRIES};
use crate::{
    Error, Result,
    crypto::{secret_state::SecretState, secret_workspace::SecretWorkspace},
};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

struct State {
    records: SecretWorkspace<Skipped>,
    used: usize,
    scan: usize,
}
impl Drop for State {
    fn drop(&mut self) {
        self.records.zeroize();
        self.used.zeroize();
        self.scan.zeroize();
    }
}
impl ZeroizeOnDrop for State {}
impl ZeroizeOnDrop for crate::crypto::secret_buffer::SecretBuffer<Skipped> {}

/// DE: Gesperrte übersprungene Einträge; leere Sammlung ist öffentlich leer.
/// EN: Locked skipped entries; an empty collection is public-empty.
#[derive(Default)]
pub struct SkippedEntries(Option<SecretState<State>>);

#[path = "skipped_entries_iter.rs"]
mod iteration;
pub use iteration::SkippedIter;

impl SkippedEntries {
    /// DE/EN: Zahl der Einträge / number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.as_ref().map_or(0, |state| state.get().used)
    }
    /// DE/EN: Leere Sammlung / empty collection.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// DE: Einen Record ohne private Kopie ausleihen.
    /// EN: Borrow one record without a private copy.
    /// # Errors
    /// DE/EN: Ungültiger Index/Record / invalid index or record.
    pub fn get(&self, index: usize) -> Result<&Skipped> {
        let state = self
            .0
            .as_ref()
            .ok_or(Error::InvalidInput { field: "index" })?
            .get();
        if index >= state.used {
            return Err(Error::InvalidInput { field: "index" });
        }
        let record = state.records.expose().get(index).ok_or(Error::Crypto)?;
        record.path()?;
        record.reason()?;
        Ok(record)
    }
    pub(super) fn push(&mut self, path: ConfidentialText, reason: SkipReason) -> Result<()> {
        if self.0.is_none() {
            self.0 = Some(SecretState::new(State {
                records: SecretWorkspace::zeroed(0)?,
                used: 0,
                scan: 0,
            })?);
        }
        let state = self.0.as_mut().ok_or(Error::Crypto)?.get_mut();
        state.reserve()?;
        state.records.expose_mut()[state.used].fill(path, reason)?;
        state.used += 1;
        Ok(())
    }
}

impl State {
    fn reserve(&mut self) -> Result<()> {
        let limit = usize::try_from(MAX_ENTRIES).map_err(|_| Error::MemoryLock)?;
        if self.used >= limit {
            return Err(Error::InvalidInput { field: "entries" });
        }
        if self.used < self.records.expose().len() {
            return Ok(());
        }
        let capacity = self
            .used
            .checked_mul(2)
            .ok_or(Error::MemoryLock)?
            .max(16)
            .min(limit);
        let mut records = SecretWorkspace::<Skipped>::zeroed(capacity)?;
        self.scan = 0;
        while self.scan < self.used {
            records.expose_mut()[self.scan].copy_from(&self.records.expose()[self.scan])?;
            self.scan += 1;
        }
        self.records = records;
        self.scan = 0;
        Ok(())
    }
}

impl fmt::Debug for SkippedEntries {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SkippedEntries([REDACTED])")
    }
}
impl PartialEq for SkippedEntries {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len()
            && (0..self.len()).all(|index| {
                self.get(index)
                    .is_ok_and(|left| other.get(index).is_ok_and(|right| left == right))
            })
    }
}
impl Eq for SkippedEntries {}

#[cfg(test)]
#[path = "skipped_entries_tests.rs"]
mod tests;
