//! DE: NT-Namensrecords vollständig in vorab gesperrtem Status-/Parser-/Ausgabespeicher.
//! EN: NT name records entirely in prelocked status/parser/output storage.
use super::{directory_records::Records, native_path::NativePath};
use crate::{
    Result,
    crypto::{secret_state::SecretState, secret_workspace::SecretWorkspace},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

struct State {
    reader: pqkeep_platform::DirectoryRead,
    words: SecretWorkspace<u32>,
    name: NativePath,
    records: Records,
}
impl Drop for State {
    fn drop(&mut self) {
        self.words.zeroize();
        self.name.zeroize();
        self.records.zeroize();
    }
}
impl ZeroizeOnDrop for State {}

fn prepared() -> Result<SecretState<State>> {
    SecretState::new(State {
        reader: pqkeep_platform::DirectoryRead::empty(),
        words: SecretWorkspace::zeroed(16_388)?,
        name: NativePath::prepare()?,
        records: Records::default(),
    })
}

pub(super) fn visit_checked(
    path: &NativePath,
    expected: &pqkeep_platform::SourceMetadata,
    consume: impl FnMut(&[u16]) -> Result<()>,
) -> Result<()> {
    let mut storage = prepared()?;
    let state = storage.get_mut();
    path.directory_into(&mut state.reader)?;
    if !state.reader.matches_identity(expected) {
        return Err(super::source_open::changed());
    }
    read_names(state, consume)
}

#[cfg(test)]
pub(super) fn visit(path: &NativePath, consume: impl FnMut(&[u16]) -> Result<()>) -> Result<()> {
    let mut storage = prepared()?;
    let state = storage.get_mut();
    path.directory_into(&mut state.reader)?;
    read_names(state, consume)
}

fn read_names(state: &mut State, mut consume: impl FnMut(&[u16]) -> Result<()>) -> Result<()> {
    while state.advance()? {
        #[cfg(test)]
        tests::observe(state);
        let encoded = state.name.encoded()?;
        let units = &encoded[..encoded.len() - 1];
        if units != [46] && units != [46, 46] {
            consume(units)?;
        }
    }
    Ok(())
}

impl State {
    fn advance(&mut self) -> Result<bool> {
        if self.records.position >= self.records.used {
            let Some(count) = self.reader.capture(self.words.expose_mut())? else {
                return Ok(false);
            };
            self.records.begin(count, self.words.expose())?;
        }
        self.records.header(self.words.expose())?;
        self.name.copy_words(
            self.words.expose(),
            self.records.position / 4 + 3,
            self.records.name_bytes / 2,
        )?;
        self.records.position = self.records.next;
        Ok(true)
    }
}

#[cfg(test)]
#[path = "native_directory_windows_tests.rs"]
mod tests;
