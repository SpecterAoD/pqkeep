//! DE: Native Verzeichnisnamen und Traversierungszustand in gesperrten Arenen.
//! EN: Native directory names and traversal state in protected arenas.
use super::{
    native_path::{NativePath, Unit},
    paths::MAX_ENTRIES,
};
use crate::{
    Error, Result,
    crypto::{secret_state::SecretState, secret_workspace::SecretWorkspace},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Default)]
struct Name {
    path: Option<NativePath>,
    directory: bool,
    identity: Option<crate::fs_identity::Identity>,
    #[cfg(windows)]
    key: Option<super::native_wtf8::Key>,
}
impl Zeroize for Name {
    fn zeroize(&mut self) {
        self.path = None;
        self.directory.zeroize();
        self.identity = None;
        #[cfg(windows)]
        {
            self.key = None;
        }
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
#[path = "native_names_identity.rs"]
mod identity;
#[path = "native_names_sort.rs"]
mod sorting;

impl NativeNames {
    pub(super) fn read(
        root: &NativePath,
        directory: &super::source_directory::Directory,
    ) -> Result<Self> {
        let mut out = Self::prepare()?;
        #[cfg(target_os = "linux")]
        {
            let _ = root;
            super::native_directory::visit_file(directory.file()?, |name| {
                out.push(name.to_bytes())
            })?;
        }
        #[cfg(windows)]
        super::native_directory_windows::visit_checked(
            root,
            directory.identity_record()?,
            |name| out.push(name),
        )?;
        out.sort()?;
        Ok(out)
    }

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
    pub(super) fn push(&mut self, bytes: &[Unit]) -> Result<()> {
        if bytes.is_empty() || bytes.contains(&Unit::from(b'/')) {
            return Err(Error::InvalidInput { field: "path" });
        }
        let state = self.0.get_mut();
        state.reserve()?;
        let slot = &mut state.records.expose_mut()[state.used];
        if let Err(error) = slot.fill(bytes) {
            slot.zeroize();
            return Err(error);
        }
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
    pub(super) fn current_text(&self) -> Result<Option<&str>> {
        let state = self.0.get();
        let record = state.record(state.position)?;
        #[cfg(target_os = "linux")]
        {
            Ok(record
                .path
                .as_ref()
                .ok_or(Error::Crypto)?
                .c_str()?
                .to_str()
                .ok())
        }
        #[cfg(windows)]
        {
            record.key.as_ref().ok_or(Error::Crypto)?.text()
        }
    }
    pub(super) fn current_lossy(&self, prefix: &str) -> Result<super::ConfidentialText> {
        let name = self.current()?.ok_or(Error::Crypto)?;
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStrExt;
            super::confidential_os_text::joined_lossy(
                prefix,
                std::ffi::OsStr::from_bytes(name.c_str()?.to_bytes()),
            )
        }
        #[cfg(windows)]
        {
            let units = name.encoded()?;
            super::confidential_os_text::joined_lossy_units(prefix, &units[..units.len() - 1])
        }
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
    #[cfg(test)]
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
            records.expose_mut()[self.scan].copy_from(&self.records.expose()[self.scan])?;
            order.expose_mut()[self.scan] = self.order.expose()[self.scan];
            self.scan += 1;
        }
        self.records = records;
        self.order = order;
        self.scan = 0;
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "native_names_tests.rs"]
mod tests;

impl Name {
    fn fill(&mut self, units: &[Unit]) -> Result<()> {
        if self.path.is_some() {
            return Err(Error::Crypto);
        }
        self.path = Some(NativePath::from_native(units)?);
        #[cfg(windows)]
        {
            self.key = Some(super::native_wtf8::Key::from_units(units)?);
        }
        Ok(())
    }
    fn copy_from(&mut self, source: &Self) -> Result<()> {
        if self.path.is_some() {
            return Err(Error::Crypto);
        }
        self.path = Some(source.path.as_ref().ok_or(Error::Crypto)?.try_duplicate()?);
        #[cfg(windows)]
        {
            self.key = Some(source.key.as_ref().ok_or(Error::Crypto)?.try_duplicate()?);
        }
        self.directory = source.directory;
        self.identity = source
            .identity
            .as_ref()
            .map(crate::fs_identity::Identity::try_duplicate)
            .transpose()?;
        Ok(())
    }
    fn key(&self) -> Result<&[u8]> {
        #[cfg(target_os = "linux")]
        {
            self.path
                .as_ref()
                .ok_or(Error::Crypto)?
                .c_str()
                .map(std::ffi::CStr::to_bytes)
        }
        #[cfg(windows)]
        {
            Ok(self.key.as_ref().ok_or(Error::Crypto)?.bytes())
        }
    }
}

#[cfg(all(test, windows))]
#[path = "native_names_windows_tests.rs"]
mod windows_tests;
