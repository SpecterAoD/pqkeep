//! DE: Sichere Ausgabe: Es wird nur in eine Temporärdatei bzw. einen Temporär-
//! ordner neben dem Ziel geschrieben. Veröffentlicht wird erst nach vollständiger
//! Prüfung; scheitert etwas, entfernt `Drop` die eigene Temporärausgabe, das Ziel
//! entsteht nie. Vorhandene Ziele werden nicht überschrieben.
//! Linux: Dateien 0600, Ordner 0700.
//!
//! EN: Safe output: data is only written to a temporary file or directory next
//! to the target. Publishing happens only after full verification; if anything
//! fails, `Drop` removes our own temporary output and the target never appears.
//! Existing targets are never overwritten. Linux: files 0600, directories 0700.

use std::fs::{self, DirBuilder};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use super::output_guard::{Guard, cleanup, make_temp_dir};
use crate::fs_identity::{is_own, rename_handle, rename_noreplace, replaced, verify};
use crate::fs_parent::Parent;
use crate::fsutil::{
    OutputFile, open_new, open_stage_at, open_unnamed_at, publish, sync_dir, temp_path,
};
use crate::{Error, Result};

#[cfg(test)]
use crate::fault_io_tests::{Point, checkpoint};

/// DE: Temporäre Ausgabe mit Aufräumen bei Fehlern. EN: Temporary output with cleanup on failure.
pub(crate) struct TempOutput {
    temp: PathBuf,
    parent: Parent,
    logical: PathBuf,
    named: bool,
    target: PathBuf,
    logical_target: PathBuf,
    is_dir: bool,
    published: bool,
    /// DE: Eigenes offenes Objekt (#338). EN: Own open object (#338).
    guard: Option<Guard>,
}

fn ensure_absent(target: &Path) -> Result<()> {
    match fs::symlink_metadata(target) {
        Ok(_) => Err(Error::Io(ErrorKind::AlreadyExists)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn dir_builder() -> DirBuilder {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
}

impl TempOutput {
    /// DE: Temporärdatei für ein Dateiziel. EN: Temporary file for a file target.
    pub fn file(target: &Path) -> Result<(Self, OutputFile)> {
        Self::file_near(target, target)
    }

    /// DE: Temporärdatei mit Namen von base. EN: Temporary file named after base.
    pub fn file_near(base: &Path, target: &Path) -> Result<(Self, OutputFile)> {
        let mut output = Self::new(base, target, false)?;
        ensure_absent(&output.target)?;
        let file = if let Some(file) = open_unnamed_at(&output.parent, &output.logical)? {
            file
        } else {
            output.parent.named(false)?;
            output.named = true;
            open_stage_at(&output.temp, &output.logical)?
        };
        output.guard = Some(Guard::file(&file)?);
        #[cfg(test)]
        checkpoint(&output.logical, Point::AfterTempCreate)?;
        Ok((output, file))
    }

    /// DE: Temporärordner für ein Ordnerziel. EN: Temporary directory for a directory target.
    pub fn dir(target: &Path) -> Result<Self> {
        let output = Self::new(target, target, true)?;
        ensure_absent(&output.target)?;
        output.prepare_dir()
    }

    /// DE: Temporärordner für unbekanntes Ziel. EN: Temporary directory for an unknown target.
    pub fn scratch_dir(base: &Path) -> Result<Self> {
        Self::new(base, base, true)?.prepare_dir()
    }

    fn prepare_dir(mut self) -> Result<Self> {
        self.parent.named(false)?;
        make_temp_dir(&self.temp)?;
        self.guard = Guard::dir(&self.temp)?;
        let guard = self.guard.as_ref().ok_or_else(replaced)?;
        self.named = true;
        #[cfg(test)]
        checkpoint(&self.logical, Point::AfterTempCreate)?;
        verify(&self.temp, guard.id)?;
        Ok(self)
    }

    /// DE: Veröffentlicht den Unterordner `child` als `target` (ohne Überschreiben) und entfernt
    /// den dann leeren Temporärordner.
    /// EN: Publishes the subdirectory `child` as `target` (no overwriting) and removes the then
    /// empty temporary directory.
    pub fn publish_child(mut self, child: &str, target: &Path) -> Result<()> {
        if target.parent() != self.logical_target.parent() {
            return Err(Error::InvalidInput { field: "path" });
        }
        let anchored = self.parent.at(target)?;
        self.parent.named(false)?;
        ensure_absent(&anchored)?;
        // DE: Quelle über das Handle (#338). EN: Source via the handle (#338).
        let source = self.path().join(child);
        let id = crate::fs_identity::Identity::at(&source)?;
        rename_noreplace(&source, &anchored)?;
        verify(&anchored, id)?;
        sync_dir(target, &anchored);
        self.published = true;
        // DE: Handle schließen (Windows: sonst kein Entfernen möglich). EN: Close the handle first.
        if self.guard.take().is_some_and(|g| is_own(&self.temp, g.id)) {
            let _ = fs::remove_dir(&self.temp);
        }
        Ok(())
    }

    fn new(base: &Path, target: &Path, is_dir: bool) -> Result<Self> {
        if base.parent() != target.parent() {
            return Err(Error::InvalidInput { field: "path" });
        }
        let parent = Parent::open(target)?;
        let logical = temp_path(base)?;
        Ok(Self {
            temp: parent.at(&logical)?,
            target: parent.at(target)?,
            logical_target: target.to_path_buf(),
            parent,
            logical,
            is_dir,
            named: false,
            published: false,
            guard: None,
        })
    }

    /// DE: Pfad der Temporärausgabe; Ordner unter Linux über das Handle (`/proc/self/fd/N`), damit
    /// ein ausgetauschter Name keine Schreibvorgänge umlenkt (#338).
    /// EN: Path of the temporary output; directories on Linux via the handle (`/proc/self/fd/N`)
    /// so a swapped name cannot redirect writes (#338).
    pub fn path(&self) -> &Path {
        self.guard
            .as_ref()
            .and_then(|g| g.via.as_deref())
            .unwrap_or(&self.temp)
    }

    /// DE: Das vorbereitete Objekt ohne Ersetzen veröffentlichen.
    /// EN: Publish the prepared object without replacing an existing entry.
    pub fn publish(mut self) -> Result<()> {
        if self.is_dir {
            ensure_absent(&self.target)?;
            #[cfg(test)]
            checkpoint(&self.logical, Point::BeforePublish)?;
            #[cfg(test)]
            checkpoint(&self.logical, Point::BeforeRename)?;
            // DE: Nur das eigene Objekt, ohne Ersetzen, danach prüfen (#338).
            // EN: Only our own object, without replacing, verified afterwards (#338).
            self.parent.named(false)?;
            let id = self.guard.as_ref().map(|g| g.id);
            if id.is_some_and(|id| !is_own(&self.temp, id)) {
                return Err(replaced().into());
            }
            match &self.guard {
                Some(g) => rename_handle(&g.handle, &self.temp, &self.target, false)?,
                None => return Err(replaced().into()),
            }
            #[cfg(test)]
            checkpoint(&self.logical_target, Point::AfterPublish)?;
            if let Some(id) = id {
                verify(&self.target, id)?;
            }
        } else {
            let guard = self.guard.as_ref().ok_or_else(replaced)?;
            if self.named {
                self.parent.named(false)?;
            }
            publish(
                &self.parent,
                (&self.temp, &self.logical),
                &guard.handle,
                &self.target,
                self.named,
                self.named,
            )?;
        }
        sync_dir(&self.logical_target, &self.target);
        self.published = true;
        Ok(())
    }
}

impl Drop for TempOutput {
    fn drop(&mut self) {
        if self.published || !self.named || self.parent.named(false).is_err() {
            return;
        }
        // DE: Nur die eigene, selbst angelegte Temporärausgabe wird entfernt.
        // EN: Only our own, self-created temporary output is removed.
        #[cfg(test)]
        if checkpoint(
            &self.logical,
            if self.is_dir {
                Point::BeforeRemoveDirAll
            } else {
                Point::BeforeRemoveFile
            },
        )
        .is_err()
        {
            return;
        }
        cleanup(&self.temp, &self.target, self.is_dir, self.guard.take());
    }
}

fn join<'a>(root: &Path, parts: impl Iterator<Item = &'a str>) -> PathBuf {
    parts.fold(root.to_path_buf(), |p, part| p.join(part))
}

/// DE: Legt einen (bereits geprüften) Ordner unter `root` an.
/// EN: Creates an (already validated) directory below `root`.
pub(crate) fn create_dir<'a>(root: &Path, parts: impl Iterator<Item = &'a str>) -> Result<()> {
    dir_builder().create(join(root, parts))?;
    Ok(())
}

/// DE: Legt eine neue Datei unter `root` an (Elternordner bei Bedarf).
/// EN: Creates a new file below `root` (parent directories if needed).
pub(crate) fn create_file<'a>(
    root: &Path,
    parts: impl Iterator<Item = &'a str>,
) -> Result<OutputFile> {
    let path = join(root, parts);
    if let Some(parent) = path.parent() {
        dir_builder().create(parent)?;
    }
    Ok(open_new(&path)?)
}
