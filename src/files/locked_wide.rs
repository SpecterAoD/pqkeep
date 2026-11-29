//! DE: Konkreten UTF16-Iterator einschließlich pending surrogate vor Nutzung sperren.
//! EN: Prelock the concrete UTF16 iterator, including its pending surrogate.
use crate::{Error, Result, crypto::secret_state::SecretState};
use std::{
    ffi::OsStr,
    os::windows::ffi::{EncodeWide, OsStrExt},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

struct State<'a> {
    iterator: EncodeWide<'a>,
    native: Option<&'a [u16]>,
    len: usize,
    position: usize,
}
impl Drop for State<'_> {
    fn drop(&mut self) {
        // DE/EN: Nur öffentliche leere Ersatzgeometrie / public empty replacement geometry only.
        self.iterator = OsStr::new("").encode_wide();
        self.native = None;
        self.len.zeroize();
        self.position.zeroize();
    }
}
impl ZeroizeOnDrop for State<'_> {}

pub(super) struct LockedWide<'a>(SecretState<State<'a>>);

impl<'a> LockedWide<'a> {
    pub(super) fn new(source: &'a OsStr) -> Result<Self> {
        let mut out = Self(SecretState::new(State {
            iterator: OsStr::new("").encode_wide(),
            native: None,
            len: 0,
            position: 0,
        })?);
        let state = out.0.get_mut();
        state.iterator = source.encode_wide();
        while state.iterator.next().is_some() {
            state.len = state.len.checked_add(1).ok_or(Error::MemoryLock)?;
        }
        state.iterator = source.encode_wide();
        Ok(out)
    }
    pub(super) fn from_units(source: &'a [u16]) -> Result<Self> {
        let mut out = Self::new(OsStr::new(""))?;
        let state = out.0.get_mut();
        state.native = Some(source);
        state.len = source.len();
        Ok(out)
    }
    pub(super) fn len(&self) -> usize {
        self.0.get().len
    }
    pub(super) fn position(&self) -> usize {
        self.0.get().position
    }
    pub(super) fn next_unit(&mut self) -> Result<Option<u16>> {
        let state = self.0.get_mut();
        let next = match state.native {
            Some(units) => units.get(state.position).copied(),
            None => state.iterator.next(),
        };
        if next.is_some() {
            state.position = state.position.checked_add(1).ok_or(Error::MemoryLock)?;
            if state.position > state.len {
                return Err(Error::Crypto);
            }
        } else if state.position != state.len {
            return Err(Error::Crypto);
        }
        Ok(next)
    }
}

#[cfg(test)]
#[path = "locked_wide_tests.rs"]
mod tests;
