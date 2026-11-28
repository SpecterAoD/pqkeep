//! DE: Native Verzeichnisnamen und Traversierungszustand in gesperrten Arenen.
//! EN: Native directory names and traversal state in protected arenas.
use super::{native_path::NativePath, paths::MAX_ENTRIES};
use crate::{
    Error, Result,
    crypto::{secret_state::SecretState, secret_workspace::SecretWorkspace},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Default)]
struct Name {
    path: Option<NativePath>,
    directory: bool,
}
impl Zeroize for Name {
    fn zeroize(&mut self) {
        self.path = None;
        self.directory.zeroize();
    }
}
impl Drop for Name {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for Name {}
impl ZeroizeOnDrop for crate::crypto::secret_buffer::SecretBuffer<Name> {}

#[derive(Default)]
struct Sort {
    start: usize,
    end: usize,
    root: usize,
    child: usize,
}
impl Zeroize for Sort {
    fn zeroize(&mut self) {
        self.start.zeroize();
        self.end.zeroize();
        self.root.zeroize();
        self.child.zeroize();
    }
}
struct State {
    records: SecretWorkspace<Name>,
    order: SecretWorkspace<usize>,
    used: usize,
    scan: usize,
    position: usize,
    sort: Sort,
}
impl Drop for State {
    fn drop(&mut self) {
        self.records.zeroize();
        self.order.zeroize();
        self.used.zeroize();
        self.scan.zeroize();
        self.position.zeroize();
        self.sort.zeroize();
    }
}
impl ZeroizeOnDrop for State {}

pub(super) struct NativeNames(SecretState<State>);
#[path = "native_names_sort.rs"]
mod sorting;

impl NativeNames {
    pub(super) fn prepare() -> Result<Self> {
        Ok(Self(SecretState::new(State {
            records: SecretWorkspace::zeroed(0)?,
            order: SecretWorkspace::zeroed(0)?,
            used: 0,
            scan: 0,
            position: 0,
            sort: Sort::default(),
        })?))
    }
    pub(super) fn push(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() || bytes.contains(&b'/') {
            return Err(Error::InvalidInput { field: "path" });
        }
        let state = self.0.get_mut();
        state.reserve()?;
        state.records.expose_mut()[state.used].path = Some(NativePath::from_native(bytes)?);
        state.order.expose_mut()[state.used] = state.used;
        state.used += 1;
        Ok(())
    }
    pub(super) fn current(&self) -> Result<Option<&NativePath>> {
        let state = self.0.get();
        if state.position == state.used {
            return Ok(None);
        }
        state.name(state.position).map(Some)
    }
    pub(super) fn advance(&mut self) -> Result<()> {
        let state = self.0.get_mut();
        if state.position >= state.used {
            return Err(Error::Crypto);
        }
        state.position += 1;
        Ok(())
    }
    pub(super) fn rewind(&mut self) {
        self.0.get_mut().position = 0;
    }
    pub(super) fn directory(&self) -> Result<bool> {
        let state = self.0.get();
        Ok(state.record(state.position)?.directory)
    }
    pub(super) fn set_directory(&mut self) -> Result<()> {
        let state = self.0.get_mut();
        let index = state.index(state.position)?;
        state
            .records
            .expose_mut()
            .get_mut(index)
            .ok_or(Error::Crypto)?
            .directory = true;
        Ok(())
    }
}
impl State {
    fn index(&self, position: usize) -> Result<usize> {
        if position >= self.used {
            return Err(Error::Crypto);
        }
        let index = *self.order.expose().get(position).ok_or(Error::Crypto)?;
        if index >= self.used {
            return Err(Error::Crypto);
        }
        Ok(index)
    }
    fn record(&self, position: usize) -> Result<&Name> {
        self.records
            .expose()
            .get(self.index(position)?)
            .ok_or(Error::Crypto)
    }
    fn name(&self, position: usize) -> Result<&NativePath> {
        self.record(position)?.path.as_ref().ok_or(Error::Crypto)
    }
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
        let mut records = SecretWorkspace::<Name>::zeroed(capacity)?;
        let mut order = SecretWorkspace::<usize>::zeroed(capacity)?;
        self.scan = 0;
        while self.scan < self.used {
            records.expose_mut()[self.scan].path = Some(
                self.records.expose()[self.scan]
                    .path
                    .as_ref()
                    .ok_or(Error::Crypto)?
                    .try_duplicate()?,
            );
            records.expose_mut()[self.scan].directory = self.records.expose()[self.scan].directory;
            order.expose_mut()[self.scan] = self.order.expose()[self.scan];
            self.scan += 1;
        }
        self.records = records;
        self.order = order;
        self.scan = 0;
        Ok(())
    }
}

#[cfg(test)]
#[path = "native_names_tests.rs"]
mod tests;
