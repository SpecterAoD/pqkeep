//! DE: Geprueften Quellordner offen halten; Linux-Lookups bleiben am eigenen Handle.
//! EN: Hold a verified source directory; Linux lookups stay bound to the own handle.

use super::{native_path::NativePath, source_open};
use crate::{Error, Result, crypto::secret_state::SecretState, fs_identity::Identity};
use std::fs::File;
use zeroize::ZeroizeOnDrop;

struct State {
    file: Option<File>,
    identity: Option<Identity>,
    #[cfg(target_os = "linux")]
    via: Option<NativePath>,
}
impl Drop for State {
    fn drop(&mut self) {
        self.file = None;
        self.identity = None;
        #[cfg(target_os = "linux")]
        {
            self.via = None;
        }
    }
}
impl ZeroizeOnDrop for State {}

pub(super) struct Directory(SecretState<State>);

#[cfg(test)]
#[path = "source_directory_tests.rs"]
mod tests;

impl Directory {
    pub(super) fn open(path: &NativePath, expected: &Identity) -> Result<Self> {
        let mut output = Self(SecretState::new(State {
            file: None,
            identity: None,
            #[cfg(target_os = "linux")]
            via: None,
        })?);
        let state = output.0.get_mut();
        state.file = Some(source_open::open_native(path, true)?);
        state.identity = Some(Identity::of(state.file.as_ref().ok_or(Error::Crypto)?)?);
        let identity = state.identity.as_ref().ok_or(Error::Crypto)?;
        if !identity.is_directory() || !identity.matches(expected) {
            return Err(source_open::changed());
        }
        #[cfg(windows)]
        if identity.is_reparse() {
            return Err(source_open::changed());
        }
        #[cfg(target_os = "linux")]
        {
            let via = crate::fs_identity::handle_path(state.file.as_ref().ok_or(Error::Crypto)?)?
                .ok_or_else(source_open::changed)?;
            state.via = Some(NativePath::from_io_path(via.expose())?);
        }
        Ok(output)
    }

    pub(super) fn file(&self) -> Result<&File> {
        self.0.get().file.as_ref().ok_or(Error::Crypto)
    }

    #[cfg(windows)]
    pub(super) fn identity_record(&self) -> Result<&pqkeep_platform::SourceMetadata> {
        Ok(self
            .0
            .get()
            .identity
            .as_ref()
            .ok_or(Error::Crypto)?
            .record())
    }

    pub(super) fn lookup<'a>(&'a self, original: &'a NativePath) -> Result<&'a NativePath> {
        #[cfg(target_os = "linux")]
        {
            let _ = original;
            self.0.get().via.as_ref().ok_or(Error::Crypto)
        }
        #[cfg(windows)]
        {
            // DE: Nur bei lebendem Schutzhandle ist die urspruengliche Namensbasis erlaubt.
            // EN: The original name base is valid only while the guard handle remains live.
            self.file().map(|_| original)
        }
    }
}
