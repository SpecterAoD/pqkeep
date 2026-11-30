//! DE: Verzeichnis-Snapshot im bereits gesperrten echten Namensrecord behalten.
//! EN: Retain directory snapshots in the already protected actual name record.
use super::NativeNames;
use crate::{Error, Result, fs_identity::Identity};

impl NativeNames {
    pub(in crate::files) fn set_directory_identity(&mut self, identity: Identity) -> Result<()> {
        let state = self.0.get_mut();
        let index = state.index(state.position)?;
        let slot = state
            .records
            .expose_mut()
            .get_mut(index)
            .ok_or(Error::Crypto)?;
        slot.identity = Some(identity);
        slot.directory = true;
        Ok(())
    }

    pub(in crate::files) fn current_identity(&self) -> Result<&Identity> {
        let state = self.0.get();
        state
            .record(state.position)?
            .identity
            .as_ref()
            .ok_or(Error::Crypto)
    }
}
