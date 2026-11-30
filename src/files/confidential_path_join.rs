//! DE: Relative Komponenten mit geschuetztem tatsaechlichem std-Iterator verbinden.
//! EN: Join relative components with the actual protected std iterator.

use super::{ConfidentialPath, Error, Result, SecretState, Zeroize, ZeroizeOnDrop};
use std::ffi::OsStr;
use std::path::{Component, Components, MAIN_SEPARATOR_STR, Prefix};

struct State<'a> {
    parts: Option<Components<'a>>,
    part: Option<Component<'a>>,
    output: Option<ConfidentialPath>,
    need_separator: bool,
    verbatim: bool,
    capacity: usize,
}

impl Zeroize for State<'_> {
    fn zeroize(&mut self) {
        self.parts = None;
        self.part = None;
        self.output = None;
        self.need_separator.zeroize();
        self.verbatim.zeroize();
        self.capacity.zeroize();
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
        parts: None,
        part: None,
        output: None,
        need_separator: false,
        verbatim: false,
        capacity: 0,
    })
}

pub(super) fn component(base: &ConfidentialPath, leaf: &OsStr) -> Result<ConfidentialPath> {
    let mut protected = empty_state()?;
    validate(leaf)?;
    let state = protected.get_mut();
    prepare(state, base, leaf)?;
    if state.verbatim {
        verbatim(state)?;
    } else {
        state
            .output
            .as_mut()
            .ok_or(Error::Crypto)?
            .0
            .get_mut()
            .path
            .append_os(base.expose().as_os_str())?;
    }
    append_leaf(state, leaf)?;
    state.output.take().ok_or(Error::Crypto)
}

fn prepare<'a>(state: &mut State<'a>, base: &'a ConfidentialPath, leaf: &OsStr) -> Result<()> {
    state.parts = Some(base.expose().components());
    state.part = state.parts.as_mut().and_then(Iterator::next);
    state.capacity = base
        .expose()
        .as_os_str()
        .as_encoded_bytes()
        .len()
        .checked_add(1)
        .and_then(|len| len.checked_add(leaf.as_encoded_bytes().len()))
        .ok_or(Error::MemoryLock)?;
    state.output = Some(ConfidentialPath::empty()?);
    state
        .output
        .as_mut()
        .ok_or(Error::Crypto)?
        .0
        .get_mut()
        .prepare(state.capacity)?;
    state.need_separator = base
        .expose()
        .as_os_str()
        .as_encoded_bytes()
        .last()
        .is_some_and(|c| *c != b'/' && !(cfg!(windows) && *c == b'\\'));
    if let Some(Component::Prefix(prefix)) = &state.part {
        state.verbatim = prefix.kind().is_verbatim();
        if matches!(prefix.kind(), Prefix::Disk(_))
            && prefix.as_os_str() == base.expose().as_os_str()
        {
            state.need_separator = false;
        }
    }
    Ok(())
}

fn validate(leaf: &OsStr) -> Result<()> {
    let bytes = leaf.as_encoded_bytes();
    if bytes.is_empty()
        || leaf == "."
        || leaf == ".."
        || bytes.contains(&0)
        || bytes.contains(&b'/')
        || cfg!(windows) && bytes.iter().any(|b| matches!(b, b'\\' | b':'))
    {
        return Err(Error::InvalidInput { field: "path" });
    }
    Ok(())
}

fn verbatim(state: &mut State<'_>) -> Result<()> {
    state.need_separator = false;
    // DE: Der neue rechte Teil ist genau Normal; keine normale Komponenten-Vec.
    // EN: The new right side is exactly Normal; no ordinary component Vec.
    while state.part.is_some() {
        if state.need_separator && !matches!(state.part, Some(Component::RootDir)) {
            state
                .output
                .as_mut()
                .ok_or(Error::Crypto)?
                .0
                .get_mut()
                .path
                .append_text(MAIN_SEPARATOR_STR)?;
        }
        let output = &mut state.output.as_mut().ok_or(Error::Crypto)?.0.get_mut().path;
        match &state.part {
            Some(Component::RootDir) => output.append_text(MAIN_SEPARATOR_STR)?,
            Some(part) => output.append_os(part.as_os_str())?,
            None => return Err(Error::Crypto),
        }
        state.need_separator = match &state.part {
            Some(Component::RootDir) => false,
            Some(Component::Prefix(prefix)) => {
                // DE: Nur Disk ist laufwerkrelativ; VerbatimDisk behaelt eine Wurzel.
                // EN: Only Disk is drive-relative; VerbatimDisk retains an implicit root.
                !matches!(prefix.kind(), Prefix::Disk(_)) && !prefix.as_os_str().is_empty()
            }
            _ => true,
        };
        state.part = state.parts.as_mut().and_then(Iterator::next);
    }
    Ok(())
}

fn append_leaf(state: &mut State<'_>, leaf: &OsStr) -> Result<()> {
    let output = &mut state.output.as_mut().ok_or(Error::Crypto)?.0.get_mut().path;
    if state.need_separator {
        output.append_text(MAIN_SEPARATOR_STR)?;
    }
    output.append_os(leaf)?;
    Ok(())
}

#[cfg(test)]
#[path = "confidential_path_join_tests.rs"]
mod tests;
