//! DE: Tatsächlichen Listen-Borrow-Cursor vor privater Quelle/Position sperren.
//! EN: Prelock the actual listing borrow cursor before private source/position.
use super::{ConfidentialEntries, ListEntry};
use crate::{Result, crypto::secret_state::SecretState};
use zeroize::{Zeroize, ZeroizeOnDrop};

struct State<'a> {
    source: Option<&'a ConfidentialEntries>,
    position: usize,
}
impl Drop for State<'_> {
    fn drop(&mut self) {
        self.source = None;
        self.position.zeroize();
    }
}
impl ZeroizeOnDrop for State<'_> {}

/// DE: Gesperrter fallibler Listen-Cursor; Einträge nur bewusst ausleihen.
/// EN: Locked fallible listing cursor; explicitly borrow entries only.
pub struct ConfidentialIter<'a>(SecretState<State<'a>>);

impl ConfidentialEntries {
    /// DE: Leeren Cursor sperren, bevor Quelle/Position übernommen werden.
    /// EN: Lock the empty cursor before assigning its source/position.
    /// # Errors
    /// DE/EN: [`crate::Error::MemoryLock`] bei Sperrverweigerung / on lock refusal.
    pub fn try_iter(&self) -> Result<ConfidentialIter<'_>> {
        let mut out = ConfidentialIter(SecretState::new(State {
            source: None,
            position: 0,
        })?);
        out.0.get_mut().source = Some(self);
        Ok(out)
    }
}
impl ConfidentialIter<'_> {
    /// DE: Bereits gesperrten Cursor ohne Allokation zurücksetzen.
    /// EN: Rewind the already locked cursor without allocation.
    pub fn rewind(&mut self) {
        self.0.get_mut().position = 0;
    }
}
impl<'a> Iterator for ConfidentialIter<'a> {
    type Item = &'a ListEntry;
    fn next(&mut self) -> Option<Self::Item> {
        let state = self.0.get_mut();
        let entry = state.source?.get(state.position)?;
        state.position += 1;
        Some(entry)
    }
}

#[cfg(test)]
#[path = "confidential_entries_iter_tests.rs"]
mod tests;
