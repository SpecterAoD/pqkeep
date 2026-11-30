//! DE: Eltern-/Blattansicht mit vorab geschuetztem echten Komponentenrecord.
//! EN: Parent/leaf views with the actual component record protected first.

use super::{ConfidentialPath, Error, Result, SecretState, Zeroize, ZeroizeOnDrop};
use std::path::{Component, Components, Path};

struct State<'a> {
    parts: Option<Components<'a>>,
    last: Option<Component<'a>>,
    selected: Option<&'a Path>,
    output: Option<ConfidentialPath>,
}

impl Zeroize for State<'_> {
    fn zeroize(&mut self) {
        self.parts = None;
        self.last = None;
        self.selected = None;
        self.output = None;
    }
}
impl Drop for State<'_> {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for State<'_> {}

fn prepared(source: &Path) -> Result<SecretState<State<'_>>> {
    let mut out = SecretState::new(State {
        parts: None,
        last: None,
        selected: None,
        output: None,
    })?;
    out.get_mut().parts = Some(source.components());
    out.get_mut().last = out
        .get_mut()
        .parts
        .as_mut()
        .and_then(DoubleEndedIterator::next_back);
    Ok(out)
}

pub(super) fn parent(source: &Path) -> Result<Option<ConfidentialPath>> {
    let mut protected = prepared(source)?;
    let state = protected.get_mut();
    if matches!(
        &state.last,
        Some(Component::Normal(_) | Component::CurDir | Component::ParentDir)
    ) {
        state.selected = Some(state.parts.as_ref().ok_or(Error::Crypto)?.as_path());
    }
    state.output = state
        .selected
        .map(ConfidentialPath::from_path)
        .transpose()?;
    Ok(state.output.take())
}

pub(super) fn file_name(source: &Path) -> Result<Option<ConfidentialPath>> {
    let mut protected = prepared(source)?;
    let state = protected.get_mut();
    if let Some(Component::Normal(name)) = &state.last {
        state.selected = Some(Path::new(*name));
    }
    state.output = state
        .selected
        .map(ConfidentialPath::from_path)
        .transpose()?;
    Ok(state.output.take())
}
