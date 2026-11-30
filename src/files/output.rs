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

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use super::ConfidentialPath;
use super::output_guard::{Guard, cleanup, make_temp_dir};
use crate::crypto::secret_state::SecretState;
use crate::fs_identity::{is_own, rename_handle, rename_noreplace, replaced, verify};
#[cfg(unix)]
use crate::fsutil::sync_dir;
use crate::fsutil::{OutputFile, open_new, open_unnamed, publish_no_overwrite};
use crate::{Error, Result};
use std::ops::{Deref, DerefMut};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[path = "output_create.rs"]
mod create;
#[path = "output_join.rs"]
mod joined;

#[cfg(test)]
#[path = "output_state_tests.rs"]
mod tests;

#[cfg(test)]
use crate::fault_io_tests::{Point, checkpoint};

/// DE: Temporäre Ausgabe mit Aufräumen bei Fehlern. EN: Temporary output with cleanup on failure.
pub(crate) struct TempOutput(SecretState<State>);

pub(crate) struct State {
    temp: ConfidentialPath,
    target: ConfidentialPath,
    is_dir: bool,
    published: bool,
    /// DE: Eigenes offenes Objekt (#338). EN: Own open object (#338).
    guard: Option<Guard>,
    pending_identity: Option<crate::fs_identity::Identity>,
}

impl Deref for TempOutput {
    type Target = State;
    fn deref(&self) -> &State {
        self.0.get()
    }
}
impl DerefMut for TempOutput {
    fn deref_mut(&mut self) -> &mut State {
        self.0.get_mut()
    }
}

impl Zeroize for State {
    fn zeroize(&mut self) {
        self.temp.zeroize();
        self.target.zeroize();
        self.guard = None;
        self.pending_identity = None;
        self.is_dir.zeroize();
        self.published.zeroize();
    }
}
impl ZeroizeOnDrop for State {}

/// DE: Temporärdatei: unter Linux namenlos, sonst benannt (#338). EN: Unnamed on Linux, else named.
fn new_file(temp: &Path) -> Result<OutputFile> {
    match open_unnamed(temp)? {
        Some(file) => Ok(file),
        None => Ok(open_new(temp)?),
    }
}

fn ensure_absent(target: &Path) -> Result<()> {
    match super::source_metadata::Metadata::read(target) {
        Ok(_) => Err(Error::Io(ErrorKind::AlreadyExists)),
        Err(Error::Io(ErrorKind::NotFound)) => Ok(()),
        Err(error) => Err(error),
    }
}

impl TempOutput {
    fn empty() -> Result<Self> {
        Ok(Self(SecretState::new(State {
            temp: ConfidentialPath::from_path(Path::new(""))?,
            target: ConfidentialPath::from_path(Path::new(""))?,
            is_dir: false,
            published: true,
            guard: None,
            pending_identity: None,
        })?))
    }

    /// DE: Veröffentlicht den Unterordner `child` als `target` (ohne Überschreiben) und entfernt
    /// den dann leeren Temporärordner.
    /// EN: Publishes the subdirectory `child` as `target` (no overwriting) and removes the then
    /// empty temporary directory.
    pub fn publish_child(mut self, child: &str, target: &Path) -> Result<()> {
        ensure_absent(target)?;
        // DE: Quelle über das Handle (#338). EN: Source via the handle (#338).
        let source = ConfidentialPath::from_path(self.path())?.join_component(child)?;
        let id = crate::fs_identity::Identity::at(source.expose())?;
        rename_noreplace(source.expose(), target)?;
        verify(target, &id)?;
        #[cfg(unix)]
        sync_dir(target)?;
        self.published = true;
        // DE: Handle schließen (Windows: sonst kein Entfernen möglich). EN: Close the handle first.
        let guard = self.guard.take();
        let own = match &guard {
            Some(g) => is_own(self.temp.expose(), &g.id)?,
            None => true,
        };
        drop(guard);
        if own {
            let _ = fs::remove_dir(self.temp.expose());
        }
        Ok(())
    }

    /// DE: Pfad der Temporärausgabe; Ordner unter Linux über das Handle (`/proc/self/fd/N`), damit
    /// ein ausgetauschter Name keine Schreibvorgänge umlenkt (#338).
    /// EN: Path of the temporary output; directories on Linux via the handle (`/proc/self/fd/N`)
    /// so a swapped name cannot redirect writes (#338).
    pub fn path(&self) -> &Path {
        self.guard
            .as_ref()
            .and_then(|g| g.via.as_ref().map(ConfidentialPath::expose))
            .unwrap_or(self.temp.expose())
    }

    /// DE: Veröffentlicht unter dem Zielnamen. Ordner: Prüfen + Umbenennen (unter
    /// POSIX ersetzt `rename` einen leeren Zielordner, daher die Prüfung direkt davor).
    /// EN: Publishes under the target name. Directories: check + rename (on POSIX
    /// `rename` replaces an empty target directory, hence the check right before).
    pub fn publish(mut self) -> Result<()> {
        if self.is_dir {
            ensure_absent(self.target.expose())?;
            #[cfg(test)]
            checkpoint(self.temp.expose(), Point::BeforePublish)?;
            #[cfg(test)]
            checkpoint(self.temp.expose(), Point::BeforeRename)?;
            // DE: Nur das eigene Objekt, ohne Ersetzen, danach prüfen (#338).
            // EN: Only our own object, without replacing, verified afterwards (#338).
            let id = self.guard.as_ref().map(|g| &g.id);
            if let Some(id) = id
                && !is_own(self.temp.expose(), id)?
            {
                return Err(replaced().into());
            }
            match &self.guard {
                Some(g) => {
                    rename_handle(&g.handle, self.temp.expose(), self.target.expose(), false)?;
                }
                None => rename_noreplace(self.temp.expose(), self.target.expose())?,
            }
            #[cfg(test)]
            checkpoint(self.target.expose(), Point::AfterPublish)?;
            if let Some(id) = id {
                verify(self.target.expose(), id)?;
            }
        } else {
            let guard = self.guard.as_ref().ok_or_else(replaced)?;
            publish_no_overwrite(self.temp.expose(), &guard.handle, self.target.expose())?;
        }
        #[cfg(unix)]
        sync_dir(self.target.expose())?;
        self.published = true;
        Ok(())
    }
}

impl State {
    fn cleanup(&mut self) {
        if self.published {
            return;
        }
        // DE: Nur die eigene, selbst angelegte Temporärausgabe wird entfernt.
        // EN: Only our own, self-created temporary output is removed.
        #[cfg(test)]
        if checkpoint(
            self.temp.expose(),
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
        cleanup(
            self.temp.expose(),
            self.target.expose(),
            self.is_dir,
            self.guard.take(),
        );
    }
}

struct Wipe<'a>(&'a mut State);
impl Drop for Wipe<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
impl Drop for State {
    fn drop(&mut self) {
        let cleanup = Wipe(self);
        cleanup.0.cleanup();
    }
}

/// DE: Legt einen (bereits geprüften) Ordner unter `root` an.
/// EN: Creates an (already validated) directory below `root`.
pub(crate) fn create_dir<'a>(root: &Path, parts: impl Iterator<Item = &'a str>) -> Result<()> {
    let path = joined::path(root, parts)?;
    super::output_directory::create_all(path.expose())?;
    Ok(())
}

/// DE: Legt eine neue Datei unter `root` an (Elternordner bei Bedarf).
/// EN: Creates a new file below `root` (parent directories if needed).
pub(crate) fn create_file<'a>(
    root: &Path,
    parts: impl Iterator<Item = &'a str>,
) -> Result<OutputFile> {
    let path = joined::path(root, parts)?;
    if let Some(parent) = path.parent()? {
        super::output_directory::create_all(parent.expose())?;
    }
    open_new(path.expose())
}
