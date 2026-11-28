//! DE: Tatsächlichen Skip-Iterator einschließlich Quelle vor Nutzung sperren.
//! EN: Prelock the actual skip iterator, including its source, before use.
use super::{Result, SecretState, Skipped, SkippedEntries};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub(super) struct State<'a> {
    source: Option<&'a SkippedEntries>,
    position: usize,
}
impl Drop for State<'_> {
    fn drop(&mut self) {
        self.source = None;
        self.position.zeroize();
    }
}
impl ZeroizeOnDrop for State<'_> {}

/// DE: Fallibler gesperrter Borrow-Cursor. EN: Fallible locked borrow cursor.
pub struct SkippedIter<'a>(pub(super) SecretState<State<'a>>);
impl SkippedEntries {
    /// DE: Konkreten Iterator vor der Quellübernahme sperren.
    /// EN: Lock the concrete iterator before binding its source.
    /// # Errors
    /// DE/EN: [`crate::Error::MemoryLock`].
    pub fn try_iter(&self) -> Result<SkippedIter<'_>> {
        let mut out = SkippedIter(SecretState::new(State {
            source: None,
            position: 0,
        })?);
        out.0.get_mut().source = Some(self);
        Ok(out)
    }
}
impl SkippedIter<'_> {
    /// DE/EN: Bereits gesperrten Cursor ohne neue Allokation zurücksetzen / rewind without allocation.
    pub fn rewind(&mut self) {
        self.0.get_mut().position = 0;
    }
}
impl<'a> Iterator for SkippedIter<'a> {
    type Item = Result<&'a Skipped>;
    fn next(&mut self) -> Option<Self::Item> {
        let state = self.0.get_mut();
        let source = state.source?;
        if state.position >= source.len() {
            return None;
        }
        let result = source.get(state.position);
        state.position += 1;
        Some(result)
    }
}
