//! DE: Eigenen Deskriptorpfad ohne gewoehnlichen Format-/PathBuf-Puffer bilden.
//! EN: Build an own descriptor path without ordinary formatting/PathBuf storage.

use super::Identity;
use crate::{
    Error, Result,
    crypto::{SecretBytes, secret_state::SecretState},
    files::ConfidentialPath,
};
use std::{fs::File, os::fd::AsRawFd, path::Path};
use zeroize::{Zeroize, ZeroizeOnDrop};

const PREFIX: &[u8] = b"/proc/self/fd/";

struct State {
    bytes: SecretBytes,
    number: u32,
    position: usize,
    count: usize,
}
impl Zeroize for State {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
        self.number.zeroize();
        self.position.zeroize();
        self.count.zeroize();
    }
}
impl Drop for State {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for State {}

fn empty_state() -> Result<SecretState<State>> {
    SecretState::new(State {
        bytes: SecretBytes::zeroed(PREFIX.len() + 10)?,
        number: 0,
        position: PREFIX.len() + 10,
        count: 0,
    })
}

fn encoded(file: &File) -> Result<SecretState<State>> {
    let mut protected = empty_state()?;
    let state = protected.get_mut();
    state.number = u32::try_from(file.as_raw_fd()).map_err(|_| Error::Crypto)?;
    state.bytes.expose_mut()[..PREFIX.len()].copy_from_slice(PREFIX);
    loop {
        state.position -= 1;
        state.bytes.expose_mut()[state.position] =
            b'0' + u8::try_from(state.number % 10).map_err(|_| Error::Crypto)?;
        state.count += 1;
        state.number /= 10;
        if state.number == 0 {
            break;
        }
    }
    state
        .bytes
        .expose_mut()
        .copy_within(state.position.., PREFIX.len());
    Ok(protected)
}

fn path(file: &File) -> Result<ConfidentialPath> {
    let protected = encoded(file)?;
    let state = protected.get();
    ConfidentialPath::from_path(Path::new(
        std::str::from_utf8(&state.bytes.expose()[..PREFIX.len() + state.count])
            .map_err(|_| Error::Crypto)?,
    ))
}

#[cfg(test)]
#[path = "fs_identity_fd_path_tests.rs"]
mod tests;

pub(crate) fn handle_path(file: &File) -> Result<Option<ConfidentialPath>> {
    let path = path(file)?;
    let identity = Identity::of(file)?;
    match Identity::at_follow(path.expose()) {
        Ok(found) => Ok(found.matches(&identity).then_some(path)),
        Err(Error::MemoryLock) => Err(Error::MemoryLock),
        Err(Error::Io(_)) => Ok(None),
        Err(error) => Err(error),
    }
}
