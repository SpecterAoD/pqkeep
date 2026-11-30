//! DE: Entpackpfade und tatsächlichen Komponenteniterator vor Befüllung schützen.
//! EN: Protect extraction paths and the actual component iterator before population.

use super::{ConfidentialPath, Error, Path, Result, SecretState, Zeroize, ZeroizeOnDrop};

struct State<'a, I> {
    iterator: Option<I>,
    component: Option<&'a str>,
    output: Option<ConfidentialPath>,
}

impl<I> Zeroize for State<'_, I> {
    fn zeroize(&mut self) {
        self.iterator = None;
        self.component = None;
        self.output = None;
    }
}
impl<I> Drop for State<'_, I> {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl<I> ZeroizeOnDrop for State<'_, I> {}

pub(super) fn path<'a, I: Iterator<Item = &'a str>>(
    root: &Path,
    parts: I,
) -> Result<ConfidentialPath> {
    let mut protected = SecretState::new(State {
        iterator: None,
        component: None,
        output: None,
    })?;
    let state = protected.get_mut();
    state.iterator = Some(parts);
    state.output = Some(ConfidentialPath::from_path(root)?);
    loop {
        state.component = state.iterator.as_mut().and_then(Iterator::next);
        if state.component.is_none() {
            break;
        }
        state.output = Some(
            state
                .output
                .as_ref()
                .ok_or(Error::Crypto)?
                .join_component(state.component.ok_or(Error::Crypto)?)?,
        );
    }
    state.output.take().ok_or(Error::Crypto)
}
