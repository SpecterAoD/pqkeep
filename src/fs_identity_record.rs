//! DE: Dateidentitaet ohne kopierbaren Privatrecord oder gewoehnliches SDK-Ziel.
//! EN: File identity without copyable private records or ordinary SDK output storage.

use crate::{Result, crypto::secret_state::SecretState};
use std::{fs::File, path::Path};

pub(crate) struct Identity(SecretState<pqkeep_platform::SourceMetadata>);

impl Identity {
    pub(crate) fn from_record(record: SecretState<pqkeep_platform::SourceMetadata>) -> Self {
        Self(record)
    }

    #[cfg(windows)]
    pub(crate) fn record(&self) -> &pqkeep_platform::SourceMetadata {
        self.0.get()
    }

    pub(crate) fn try_duplicate(&self) -> Result<Self> {
        let mut output = Self::empty()?;
        self.0.get().copy_identity_into(output.0.get_mut())?;
        Ok(output)
    }

    pub(crate) fn empty() -> Result<Self> {
        Ok(Self(SecretState::new(
            pqkeep_platform::SourceMetadata::empty(),
        )?))
    }

    pub(crate) fn of(file: &File) -> Result<Self> {
        let mut out = Self::empty()?;
        out.capture_file(file)?;
        Ok(out)
    }

    pub(crate) fn capture_file(&mut self, file: &File) -> Result<()> {
        self.0.get_mut().capture_file(file)?;
        Ok(())
    }

    pub(crate) fn at(path: &Path) -> Result<Self> {
        let mut out = Self::empty()?;
        crate::files::native_identity::capture(path, out.0.get_mut())?;
        Ok(out)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn at_follow(path: &Path) -> Result<Self> {
        let mut out = Self::empty()?;
        crate::files::native_identity::capture_follow(path, out.0.get_mut())?;
        Ok(out)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn is_private_directory(&self) -> bool {
        self.0
            .get()
            .is_private_directory(rustix::process::geteuid().as_raw())
    }

    #[cfg(windows)]
    pub(crate) fn is_directory_without_reparse(&self) -> bool {
        self.0.get().is_dir() && !self.0.get().has_reparse_point()
    }

    #[cfg(windows)]
    pub(crate) fn is_reparse(&self) -> bool {
        self.0.get().has_reparse_point()
    }
}

impl Identity {
    pub(crate) fn matches(&self, other: &Self) -> bool {
        self.0.get().same_identity(other.0.get())
    }

    pub(crate) fn matches_file(&self, expected: &Self, bytes: u64) -> bool {
        self.0.get().is_file() && self.0.get().bytes() == bytes && self.matches(expected)
    }

    pub(crate) fn is_directory(&self) -> bool {
        self.0.get().is_dir()
    }
}
impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Identity([REDACTED])")
    }
}

#[cfg(test)]
#[path = "fs_identity_record_tests.rs"]
mod tests;
