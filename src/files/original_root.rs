//! DE: Original-Wurzelname und Praesenz vor Archivdaten gemeinsam sperren.
//! EN: Prelock original root name and presence together before archive data.
use super::super::ConfidentialText;
use crate::{Error, Result, crypto::secret_state::SecretState};
use zeroize::{Zeroize, ZeroizeOnDrop};

struct State {
    name: ConfidentialText,
    present: bool,
}
impl Zeroize for State {
    fn zeroize(&mut self) {
        self.name.zeroize();
        self.present.zeroize();
    }
}
impl Drop for State {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for State {}

pub(super) struct Root(SecretState<State>);
impl Root {
    pub(super) fn empty() -> Result<Self> {
        Ok(Self(SecretState::new(State {
            name: ConfidentialText::prepare()?,
            present: false,
        })?))
    }

    pub(super) fn observe(&mut self, path: &str, is_file: bool) -> Result<()> {
        let state = self.0.get_mut();
        if !state.present {
            if is_file || path.contains('/') {
                return Err(invalid());
            }
            // DE: Privaten Namen erst nach erfolgreicher Sperre im Ziel fuellen.
            // EN: Populate the private destination name only after locking succeeds.
            state.name = ConfidentialText::from_text(path)?;
            state.present = true;
            return Ok(());
        }
        if path
            .strip_prefix(state.name.expose()?)
            .is_some_and(|rest| rest.starts_with('/'))
        {
            Ok(())
        } else {
            Err(invalid())
        }
    }

    pub(super) fn name(&self) -> Result<&str> {
        let state = self.0.get();
        if state.present {
            state.name.expose()
        } else {
            Err(invalid())
        }
    }
}

pub(super) fn invalid() -> Error {
    Error::InvalidInput {
        field: "original_name",
    }
}

#[cfg(test)]
#[path = "original_root_tests.rs"]
mod tests;
