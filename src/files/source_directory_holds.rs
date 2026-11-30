//! DE: Windows-Ordnerhandles bis Durchlaufende in vorab gesperrten Slots halten.
//! EN: Retain Windows directory handles until walk completion in prelocked slots.

#[cfg(windows)]
use crate::crypto::secret_workspace::SecretWorkspace;
use crate::{Error, Result, crypto::secret_state::SecretState};
use std::fs::File;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(windows)]
#[derive(Default)]
struct Held(Option<File>);
#[cfg(windows)]
impl Zeroize for Held {
    fn zeroize(&mut self) {
        self.0 = None;
    }
}
#[cfg(windows)]
impl Drop for Held {
    fn drop(&mut self) {
        self.zeroize();
    }
}
#[cfg(windows)]
impl ZeroizeOnDrop for crate::crypto::secret_buffer::SecretBuffer<Held> {}

struct State {
    #[cfg(windows)]
    records: Option<SecretWorkspace<Held>>,
    used: usize,
    #[cfg(windows)]
    scan: usize,
}
impl Drop for State {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            self.records = None;
            self.scan.zeroize();
        }
        self.used.zeroize();
    }
}
impl ZeroizeOnDrop for State {}
pub(super) struct Holds(SecretState<State>);

#[cfg(all(test, windows))]
#[path = "source_directory_holds_tests.rs"]
mod tests;

impl Holds {
    pub(super) fn new() -> Result<Self> {
        Ok(Self(SecretState::new(State {
            #[cfg(windows)]
            records: None,
            used: 0,
            #[cfg(windows)]
            scan: 0,
        })?))
    }

    pub(super) fn retain(&mut self, file: &File) -> Result<()> {
        let state = self.0.get_mut();
        #[cfg(windows)]
        {
            state.reserve()?;
            state.records.as_mut().ok_or(Error::Crypto)?.expose_mut()[state.used].0 =
                Some(file.try_clone()?);
        }
        #[cfg(not(windows))]
        let _ = file;
        state.used = state.used.checked_add(1).ok_or(Error::MemoryLock)?;
        Ok(())
    }
}

#[cfg(windows)]
impl State {
    fn reserve(&mut self) -> Result<()> {
        if self
            .records
            .as_ref()
            .is_some_and(|slots| self.used < slots.expose().len())
        {
            return Ok(());
        }
        let limit = usize::try_from(super::paths::MAX_ENTRIES).map_err(|_| Error::MemoryLock)? + 1;
        let capacity = self
            .used
            .checked_mul(2)
            .ok_or(Error::MemoryLock)?
            .max(16)
            .min(limit);
        if self.used >= capacity {
            return Err(Error::InvalidInput { field: "entries" });
        }
        let mut next = SecretWorkspace::<Held>::zeroed(capacity)?;
        self.scan = 0;
        while self.scan < self.used {
            next.expose_mut()[self.scan].0 =
                self.records.as_mut().ok_or(Error::Crypto)?.expose_mut()[self.scan]
                    .0
                    .take();
            self.scan += 1;
        }
        self.records = Some(next);
        self.scan = 0;
        Ok(())
    }
}
