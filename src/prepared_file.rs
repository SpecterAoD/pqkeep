//! DE: Besitz der Stagingdatei vom Öffnen bis zum Commit.
//! EN: Own the staging file from open through commit.

use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
};

#[cfg(test)]
use crate::fault_io_tests::{Point, checkpoint};
use crate::fs_identity::{Identity, is_own, release_name, rename_handle, replaced, verify};
use crate::fs_parent::Parent;
use crate::fsutil::{OutputFile, handle_of, open_stage_at, publish, sync_dir};

pub(crate) struct PreparedFile {
    parent: std::sync::Arc<Parent>,
    file: File,
    id: Identity,
    temp: PathBuf,
    target: PathBuf,
    logical: PathBuf,
    logical_target: PathBuf,
    replace: bool,
    committed: bool,
}

impl PreparedFile {
    pub(crate) fn named(
        temp: &Path,
        target: &Path,
        replace: bool,
    ) -> io::Result<(Self, OutputFile)> {
        Self::in_parent(
            std::sync::Arc::new(Parent::open(target)?),
            temp,
            target,
            replace,
        )
    }

    pub(crate) fn in_parent(
        parent: std::sync::Arc<Parent>,
        temp: &Path,
        target: &Path,
        replace: bool,
    ) -> io::Result<(Self, OutputFile)> {
        if temp.parent() != target.parent() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        parent.named(replace)?;
        let target_at = parent.at(target)?;
        let temp_at = parent.at(temp)?;
        let writer = open_stage_at(&temp_at, temp)?;
        let file = handle_of(&writer)?;
        let id = Identity::of(&file)?;
        Ok((
            Self {
                parent,
                file,
                id,
                temp: temp_at,
                target: target_at,
                logical: temp.to_path_buf(),
                logical_target: target.to_path_buf(),
                replace,
                committed: false,
            },
            writer,
        ))
    }

    pub(crate) fn commit(mut self, strict: bool) -> io::Result<()> {
        if self.replace {
            #[cfg(test)]
            checkpoint(&self.logical, Point::BeforePublish)?;
            #[cfg(test)]
            checkpoint(&self.logical, Point::BeforeRename)?;
            self.parent.named(true)?;
            if !is_own(&self.temp, self.id) {
                return Err(replaced());
            }
            rename_handle(&self.file, &self.temp, &self.target, true)?;
            self.committed = true;
            #[cfg(test)]
            checkpoint(&self.logical_target, Point::AfterPublish)?;
            verify(&self.target, self.id)?;
        } else {
            self.parent.named(false)?;
            publish(
                &self.parent,
                (&self.temp, &self.logical),
                &self.file,
                &self.target,
                !strict,
                true,
            )?;
            self.committed = true;
        }
        sync_dir(&self.logical_target, &self.target);
        Ok(())
    }
}

impl Drop for PreparedFile {
    fn drop(&mut self) {
        if self.committed || self.parent.named(self.replace).is_err() {
            return;
        }
        #[cfg(test)]
        if checkpoint(&self.logical, Point::BeforeRemoveFile).is_err() {
            return;
        }
        if is_own(&self.temp, self.id) {
            let _ = release_name(&self.temp, &self.file);
        }
    }
}
