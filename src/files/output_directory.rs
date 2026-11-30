//! DE: Rekursive Ordnerausgabe ohne normale Pfad-/Komponentenallokationen.
//! EN: Recursive directory output without ordinary path/component allocations.

use super::{native_path::NativePath, source_metadata::Metadata};
use crate::{
    Error, Result,
    crypto::{secret_state::SecretState, secret_workspace::SecretWorkspace},
};
use std::path::{Ancestors, Path};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Default)]
struct Ancestor<'a>(Option<&'a Path>);
impl Zeroize for Ancestor<'_> {
    fn zeroize(&mut self) {
        self.0 = None;
    }
}
impl Drop for Ancestor<'_> {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for crate::crypto::secret_buffer::SecretBuffer<Ancestor<'_>> {}

struct State<'a> {
    iterator: Option<Ancestors<'a>>,
    current: Option<&'a Path>,
    paths: Option<SecretWorkspace<Ancestor<'a>>>,
    index: usize,
}
impl Zeroize for State<'_> {
    fn zeroize(&mut self) {
        self.iterator = None;
        self.current = None;
        self.paths = None;
        self.index.zeroize();
    }
}
impl Drop for State<'_> {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for State<'_> {}

fn prepared(path: &Path) -> Result<SecretState<State<'_>>> {
    let mut out = SecretState::new(State {
        iterator: None,
        current: None,
        paths: None,
        index: 0,
    })?;
    let state = out.get_mut();
    state.iterator = Some(path.ancestors());
    while state.iterator.as_mut().and_then(Iterator::next).is_some() {
        state.index = state.index.checked_add(1).ok_or(Error::MemoryLock)?;
    }
    state.paths = Some(SecretWorkspace::with_capacity(state.index)?);
    state.iterator = Some(path.ancestors());
    state.index = 0;
    loop {
        state.current = state.iterator.as_mut().and_then(Iterator::next);
        let Some(path) = state.current else {
            break;
        };
        let paths = state.paths.as_mut().ok_or(Error::Crypto)?;
        paths.push_preallocated(Ancestor::default())?;
        paths.expose_mut()[state.index].0 = Some(path);
        state.index += 1;
    }
    Ok(out)
}

pub(super) fn create_all(path: &Path) -> Result<()> {
    let mut protected = prepared(path)?;
    let state = protected.get_mut();
    while state.index != 0 {
        state.index -= 1;
        state.current = state.paths.as_ref().ok_or(Error::Crypto)?.expose()[state.index].0;
        let path = state.current.ok_or(Error::Crypto)?;
        if !path.as_os_str().is_empty() {
            create_or_existing(path)?;
        }
    }
    Ok(())
}

fn create_or_existing(path: &Path) -> Result<()> {
    match NativePath::from_io_path(path)?.create_directory(false) {
        Ok(()) => Ok(()),
        Err(Error::MemoryLock) => Err(Error::MemoryLock),
        Err(error) => match Metadata::read_follow(path) {
            Ok(metadata) if metadata.is_dir() => Ok(()),
            Err(Error::MemoryLock) => Err(Error::MemoryLock),
            _ => Err(error),
        },
    }
}

#[cfg(test)]
#[path = "output_directory_tests.rs"]
mod tests;
