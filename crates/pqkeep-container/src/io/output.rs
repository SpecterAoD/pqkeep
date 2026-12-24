//! Safe output: data is only written to a temporary file next to the target. Before publication,
//! `Drop` removes only our own temporary file on failure. If a later check fails, the target may
//! already exist and is not blindly removed. Existing targets are never overwritten. Mode 0600.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use super::output_guard::{Guard, cleanup, new_file};
use crate::fsutil::{OutputFile, handle_of, publish_no_overwrite, sync_dir, temp_path};
use crate::{Error, Result};

#[cfg(any(test, feature = "test-support"))]
use crate::test_support::faults::{Point, checkpoint};

/// DE: Temporäre Ausgabe mit Aufräumen bei Fehlern. EN: Temporary output with cleanup on failure.
pub struct TempOutput {
    temp: PathBuf,
    target: PathBuf,
    published: bool,
    /// DE: Eigenes offenes Objekt (#338). EN: Own open object (#338).
    guard: Guard,
}

fn ensure_absent(target: &Path) -> Result<()> {
    if fs::symlink_metadata(target).is_ok() {
        return Err(Error::Io(ErrorKind::AlreadyExists));
    }
    Ok(())
}

impl TempOutput {
    /// DE: Temporärdatei für ein Dateiziel. EN: Temporary file for a file target.
    ///
    /// # Errors
    /// [`Error::Io`]; the target is then left as it was.
    pub fn file(target: &Path) -> Result<(Self, OutputFile)> {
        ensure_absent(target)?;
        let temp = temp_path(target)?;
        let file = new_file(&temp)?;
        let output = Self {
            guard: Guard::file(&file)?,
            temp,
            target: target.to_path_buf(),
            published: false,
        };
        #[cfg(any(test, feature = "test-support"))]
        if let Err(error) = checkpoint(&output.temp, Point::AfterTempCreate) {
            drop(file);
            return Err(error.into());
        }
        Ok((output, file))
    }

    /// DE: Wie [`Self::file`], für Klartext: abgelehnt, wenn andere die Datei lesen könnten (FAT).
    /// EN: Like [`Self::file`], for plaintext: refused if others could read the file (FAT).
    ///
    /// # Errors
    /// As [`Self::file`]; [`Error::InvalidInput`] (`readable_by_others`) if refused.
    pub fn secret_file(target: &Path) -> Result<(Self, OutputFile)> {
        let (output, file) = Self::file(target)?;
        crate::fs_policy::ensure_private(&handle_of(&file)?.metadata()?)?;
        Ok((output, file))
    }

    /// DE: Veröffentlicht unter dem Zielnamen. EN: Publishes under the target name.
    ///
    /// # Errors
    /// [`Error::Io`] if the target exists or publishing fails.
    pub fn publish(mut self) -> Result<()> {
        publish_no_overwrite(&self.temp, &self.guard.handle, &self.target)?;
        sync_dir(&self.target);
        self.published = true;
        Ok(())
    }
}

impl Drop for TempOutput {
    fn drop(&mut self) {
        if self.published {
            return;
        }
        #[cfg(any(test, feature = "test-support"))]
        if checkpoint(&self.temp, Point::BeforeRemoveFile).is_err() {
            return;
        }
        cleanup(&self.temp, &self.target, &self.guard);
    }
}
