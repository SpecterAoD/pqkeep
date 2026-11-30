//! DE: Echte Basis-/Vorschlags-/Auswahlrecords vor privaten Originalnamen sperren.
//! EN: Lock actual base/proposed/selected records before private original names.

use super::{ChooseTarget, ConfidentialPath};
use crate::{Error, Result, crypto::secret_state::SecretState};
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop};

struct State<'a> {
    source: Option<ConfidentialPath>,
    directory: Option<ConfidentialPath>,
    leaf: Option<ConfidentialPath>,
    base: Option<ConfidentialPath>,
    proposed: Option<ConfidentialPath>,
    selected: Option<ConfidentialPath>,
    choose: Option<ChooseTarget<'a>>,
}
impl Zeroize for State<'_> {
    fn zeroize(&mut self) {
        self.source = None;
        self.directory = None;
        self.leaf = None;
        self.base = None;
        self.proposed = None;
        self.selected = None;
        self.choose = None;
    }
}
impl Drop for State<'_> {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for State<'_> {}
pub(super) struct Targets<'a>(SecretState<State<'a>>);

impl<'a> Targets<'a> {
    pub(super) fn empty() -> Result<Self> {
        Ok(Self(SecretState::new(State {
            source: None,
            directory: None,
            leaf: None,
            base: None,
            proposed: None,
            selected: None,
            choose: None,
        })?))
    }

    pub(super) fn prepare(
        &mut self,
        source: &Path,
        directory: &Path,
        choose: ChooseTarget<'a>,
    ) -> Result<()> {
        let state = self.0.get_mut();
        state.source = Some(ConfidentialPath::from_path(source)?);
        state.directory = Some(ConfidentialPath::from_path(directory)?);
        state.leaf = state.source.as_ref().ok_or(Error::Crypto)?.file_name()?;
        let leaf = state
            .leaf
            .as_ref()
            .ok_or(Error::InvalidInput { field: "path" })?;
        state.base = Some(
            state
                .directory
                .as_ref()
                .ok_or(Error::Crypto)?
                .join_os_component(leaf.expose().as_os_str())?,
        );
        state.choose = Some(choose);
        Ok(())
    }

    pub(super) fn base(&self) -> Result<&Path> {
        Ok(self.0.get().base.as_ref().ok_or(Error::Crypto)?.expose())
    }

    pub(super) fn pick(&mut self, name: &str) -> Result<ConfidentialPath> {
        let state = self.0.get_mut();
        state.proposed = Some(
            state
                .directory
                .as_ref()
                .ok_or(Error::Crypto)?
                .join_component(name)?,
        );
        state.selected = state.choose.ok_or(Error::Crypto)?(
            state.proposed.as_ref().ok_or(Error::Crypto)?.expose(),
        )?;
        #[cfg(test)]
        tests::record(state);
        state.proposed = None;
        state
            .selected
            .take()
            .ok_or(Error::Io(std::io::ErrorKind::AlreadyExists))
    }
}

#[cfg(test)]
#[path = "original_paths_tests.rs"]
mod tests;
