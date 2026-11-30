//! DE: Temporärnamen ohne gewöhnliche private Format-/OS-Zeichenpuffer aufbauen.
//! EN: Build temporary names without ordinary private formatting/OS-string buffers.

use super::{ConfidentialPath, Error, Result, SecretState, Zeroize, ZeroizeOnDrop};
use crate::{
    crypto::{SecretBytes, rng},
    files::ConfidentialText,
};
use std::path::Path;

const HEX: &[u8; 16] = b"0123456789abcdef";

struct State<'a> {
    source: Option<ConfidentialPath>,
    parent: Option<ConfidentialPath>,
    name: Option<ConfidentialPath>,
    suffix: Option<ConfidentialText>,
    filename: Option<ConfidentialPath>,
    tag: Option<&'a ConfidentialText>,
    nonce: SecretBytes,
    hex: SecretBytes,
    position: usize,
    byte: u8,
}

impl Zeroize for State<'_> {
    fn zeroize(&mut self) {
        self.source = None;
        self.parent = None;
        self.name = None;
        self.suffix = None;
        self.filename = None;
        self.tag = None;
        self.nonce.zeroize();
        self.hex.zeroize();
        self.position.zeroize();
        self.byte.zeroize();
    }
}
impl Drop for State<'_> {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for State<'_> {}

fn empty_state<'a>() -> Result<SecretState<State<'a>>> {
    SecretState::new(State {
        source: None,
        parent: None,
        name: None,
        suffix: None,
        filename: None,
        tag: None,
        nonce: SecretBytes::zeroed(8)?,
        hex: SecretBytes::zeroed(16)?,
        position: 0,
        byte: 0,
    })
}

pub(super) fn path(source: &Path, tag: Option<&ConfidentialText>) -> Result<ConfidentialPath> {
    let mut protected = empty_state()?;
    let state = protected.get_mut();
    state.tag = tag;
    state.source = Some(ConfidentialPath::from_path(source)?);
    prepare_source(state)?;
    suffix(state)?;
    state.filename = Some(ConfidentialPath::from_parts(
        ".",
        state
            .name
            .as_ref()
            .ok_or(Error::Crypto)?
            .expose()
            .as_os_str(),
        state.suffix.as_ref().ok_or(Error::Crypto)?.expose()?,
    )?);
    state
        .parent
        .as_ref()
        .ok_or(Error::Crypto)?
        .join_os_component(
            state
                .filename
                .as_ref()
                .ok_or(Error::Crypto)?
                .expose()
                .as_os_str(),
        )
}

fn prepare_source(state: &mut State<'_>) -> Result<()> {
    state.name = state.source.as_ref().ok_or(Error::Crypto)?.file_name()?;
    if state.name.is_none() {
        return Err(Error::InvalidInput { field: "path" });
    }
    state.parent = state.source.as_ref().ok_or(Error::Crypto)?.parent()?;
    if state.parent.is_none() {
        return Err(Error::InvalidInput { field: "path" });
    }
    Ok(())
}

fn suffix(state: &mut State<'_>) -> Result<()> {
    rng::fill(state.nonce.expose_mut())?;
    while state.position < state.nonce.len() {
        state.byte = state.nonce.expose()[state.position];
        state.hex.expose_mut()[state.position * 2] = HEX[usize::from(state.byte >> 4)];
        state.hex.expose_mut()[state.position * 2 + 1] = HEX[usize::from(state.byte & 15)];
        state.position += 1;
    }
    state.suffix = Some(ConfidentialText::joined(
        ".tmp-",
        match state.tag {
            Some(tag) => tag.expose()?,
            None => "",
        },
    )?);
    state.suffix = Some(ConfidentialText::joined(
        state.suffix.as_ref().ok_or(Error::Crypto)?.expose()?,
        std::str::from_utf8(state.hex.expose()).map_err(|_| Error::Crypto)?,
    )?);
    Ok(())
}

#[cfg(test)]
#[path = "confidential_path_temp_tests.rs"]
mod tests;
