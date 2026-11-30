//! DE: Rust-1.88-Pfadsemantik mit gesperrten Zielen statt gewöhnlicher UTF16-Vecs.
//! EN: Rust1.88 path semantics using locked destinations instead of ordinary UTF16 Vecs.
//! DE/EN: Adapted branch logic: rust-lang/rust1.88 library/std/src/sys/path/windows.rs,
//! `get_long_path(prefer_verbatim=true)`, MIT OR Apache-2.0; no cryptographic changes.

use super::{Error, NativePath, Result};
use crate::crypto::secret_state::SecretState;
use zeroize::{Zeroize, ZeroizeOnDrop};

const SEP: u16 = 92;
const ALT: u16 = 47;
const COLON: u16 = 58;
const QUERY: u16 = 63;
const VERBATIM: &[u16] = &[SEP, SEP, QUERY, SEP];
const NT: &[u16] = &[SEP, QUERY, QUERY, SEP];
const UNC: &[u16] = &[SEP, SEP, QUERY, SEP, 85, 78, 67, SEP];
const MAX_NATIVE: usize = 32768;
const LEGACY_MAX_PATH: usize = 248;

fn unchanged(path: &[u16]) -> bool {
    if path.starts_with(VERBATIM) || path.starts_with(NT) || path == [0] {
        return true;
    }
    if path.len() >= LEGACY_MAX_PATH {
        return false;
    }
    match path {
        [drive, COLON, 0] | [drive, COLON, SEP | ALT, ..] if *drive != SEP && *drive != ALT => true,
        [SEP | ALT, SEP | ALT, ..] => true,
        _ => false,
    }
}

#[cfg(test)]
#[path = "native_path_windows_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "native_rename_windows_tests.rs"]
mod rename_tests;

pub(super) fn for_open(input: &NativePath) -> Result<Option<NativePath>> {
    let path = input.encoded()?;
    if unchanged(path) {
        return Ok(None);
    }
    let mut absolute = NativePath::prepare()?;
    absolute.allocate(259)?;
    for _ in 0..4 {
        let count = pqkeep_platform::absolute_path_into(path, absolute.0.get_mut().0.expose_mut())?;
        if count < absolute.0.get().0.expose().len() {
            absolute.0.get_mut().0.truncate(count + 1);
            return with_prefix(&absolute).map(Some);
        }
        if count >= MAX_NATIVE {
            return Err(Error::InvalidInput { field: "path" });
        }
        absolute.allocate(count)?;
    }
    Err(Error::Io(std::io::ErrorKind::InvalidInput))
}

fn with_prefix(absolute: &NativePath) -> Result<NativePath> {
    let units = absolute.encoded()?;
    let raw = &units[..units.len() - 1];
    let (prefix, skip) = match raw {
        [_, COLON, SEP, ..] => (VERBATIM, 0),
        [SEP, SEP, 46, SEP, ..] => (VERBATIM, 4),
        [SEP, SEP | QUERY, QUERY, SEP, ..] => (&[][..], 0),
        [SEP, SEP, ..] => (UNC, 2),
        _ => (&[][..], 0),
    };
    let tail = &raw[skip..];
    let len = prefix
        .len()
        .checked_add(tail.len())
        .ok_or(Error::MemoryLock)?;
    let mut out = NativePath::prepare()?;
    out.allocate(len)?;
    let target = out.0.get_mut().0.expose_mut();
    target[..prefix.len()].copy_from_slice(prefix);
    target[prefix.len()..len].copy_from_slice(tail);
    Ok(out)
}

#[derive(Default)]
struct CopyPosition {
    base: usize,
    count: usize,
    read: usize,
}
impl Drop for CopyPosition {
    fn drop(&mut self) {
        self.base.zeroize();
        self.count.zeroize();
        self.read.zeroize();
    }
}
impl ZeroizeOnDrop for CopyPosition {}

impl NativePath {
    pub(in crate::files) fn rename_handle(
        &self,
        file: &std::fs::File,
        replace: bool,
    ) -> Result<()> {
        let converted = for_open(self)?;
        let mut request = SecretState::new(pqkeep_platform::RenameInfo::empty())?;
        let mut storage = crate::crypto::secret_workspace::SecretWorkspace::<u64>::zeroed(
            pqkeep_platform::RENAME_STORAGE_WORDS,
        )?;
        #[cfg(test)]
        rename_tests::physical(&request, &storage);
        let result = request.get_mut().rename(
            file,
            converted.as_ref().unwrap_or(self).encoded()?,
            replace,
            storage.expose_mut(),
        );
        #[cfg(test)]
        rename_tests::physical(&request, &storage);
        result.map_err(Into::into)
    }

    pub(in crate::files) fn open_source(&self, directory: bool) -> Result<std::fs::File> {
        let converted = for_open(self)?;
        pqkeep_platform::open_source(converted.as_ref().unwrap_or(self).encoded()?, directory)
            .map_err(Into::into)
    }

    pub(in crate::files) fn open_directory_guard(&self) -> Result<std::fs::File> {
        let converted = for_open(self)?;
        pqkeep_platform::open_directory_guard(converted.as_ref().unwrap_or(self).encoded()?)
            .map_err(Into::into)
    }

    pub(in crate::files) fn directory_into(
        &self,
        output: &mut pqkeep_platform::DirectoryRead,
    ) -> Result<()> {
        let normalized = for_open(self)?;
        output.open_into(normalized.as_ref().unwrap_or(self).encoded()?)?;
        Ok(())
    }

    pub(in crate::files) fn copy_words(
        &mut self,
        words: &[u32],
        base: usize,
        count: usize,
    ) -> Result<()> {
        let mut position = SecretState::new(CopyPosition::default())?;
        let state = position.get_mut();
        state.base = base;
        state.count = count;
        let needed = count.checked_add(1).ok_or(Error::MemoryLock)? / 2;
        if base.checked_add(needed).is_none_or(|end| end > words.len()) {
            return Err(Error::Crypto);
        }
        self.allocate(count)?;
        while state.read < state.count {
            let word = words[state.base + state.read / 2];
            let unit = u16::try_from((word >> (16 * (state.read % 2))) & 0xffff)
                .map_err(|_| Error::Crypto)?;
            if unit == 0 {
                return Err(Error::InvalidInput { field: "path" });
            }
            self.0.get_mut().0.expose_mut()[state.read] = unit;
            state.read += 1;
        }
        Ok(())
    }

    pub(in crate::files) fn joined(parent: &Self, leaf: &Self) -> Result<Self> {
        let base = parent.encoded()?;
        let name = leaf.encoded()?;
        let (base, name) = (&base[..base.len() - 1], &name[..name.len() - 1]);
        joining::joined(base, name)
    }
}

#[path = "native_path_join_windows.rs"]
mod joining;
