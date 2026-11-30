//! DE: Freie Zielwahl ohne normale Pfad-/Formatbesitzer oder IO-Fehler als Abwesenheit.
//! EN: Free-target selection without ordinary path/format owners or IO-as-absence fallback.

use super::{ConfidentialPath, numbered_target_name, source_metadata::Metadata};
use crate::{Error, Result, crypto::secret_state::SecretState};
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop};

struct State {
    source: Option<ConfidentialPath>,
    parent: Option<ConfidentialPath>,
    leaf: Option<ConfidentialPath>,
    candidate: Option<ConfidentialPath>,
    number: u32,
}
impl Drop for State {
    fn drop(&mut self) {
        self.source = None;
        self.parent = None;
        self.leaf = None;
        self.candidate = None;
        self.number.zeroize();
    }
}
impl ZeroizeOnDrop for State {}

fn absent(path: &Path) -> Result<bool> {
    match Metadata::read(path) {
        Ok(_) => Ok(false),
        Err(Error::Io(std::io::ErrorKind::NotFound)) => Ok(true),
        Err(error) => Err(error),
    }
}

/// DE: Ziel unveraendert oder nummeriert bis99 waehlen; ein vorhandener Link zaehlt als belegt.
/// EN: Select the unchanged target or numbered alternatives up to99; existing links count as occupied.
/// # Errors
/// DE/EN: Speichersperr-/Pfad-/IO-Fehler bleiben Fehler / memory lock, path and IO errors propagate.
pub fn choose_free_target(target: &Path) -> Result<Option<ConfidentialPath>> {
    let mut state = SecretState::new(State {
        source: None,
        parent: None,
        leaf: None,
        candidate: None,
        number: 2,
    })?;
    #[cfg(test)]
    tests::physical(state.get());
    let state = state.get_mut();
    state.source = Some(ConfidentialPath::from_path(target)?);
    #[cfg(test)]
    tests::physical(state);
    if absent(state.source.as_ref().ok_or(Error::Crypto)?.expose())? {
        return Ok(state.source.take());
    }
    state.leaf = state.source.as_ref().ok_or(Error::Crypto)?.file_name()?;
    let Some(leaf) = &state.leaf else {
        return Ok(None);
    };
    let Some(name) = leaf.expose().as_os_str().to_str() else {
        return Ok(None);
    };
    state.parent = state.source.as_ref().ok_or(Error::Crypto)?.parent()?;
    let Some(parent) = &state.parent else {
        return Ok(None);
    };
    while state.number < 100 {
        let numbered = numbered_target_name::numbered(name, state.number)?;
        state.candidate = Some(parent.join_component(numbered.expose()?)?);
        #[cfg(test)]
        tests::physical(state);
        if absent(state.candidate.as_ref().ok_or(Error::Crypto)?.expose())? {
            return Ok(state.candidate.take());
        }
        state.number += 1;
    }
    Ok(None)
}

#[cfg(test)]
#[path = "target_selection_tests.rs"]
mod tests;
