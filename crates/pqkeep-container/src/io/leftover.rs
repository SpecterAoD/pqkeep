//! Remove leftovers of earlier runs bound to the inspected object (#338 part 4): finding records the
//! file's identity; removal reopens it without following links and deletes only with the same
//! identity, and only in directories that are not foreign-writable.

use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use super::source_open::{Kind, observe};
use crate::Result;
use crate::fs_identity::{Identity, is_own, replaced};

/// DE: Ein gefundener Rest, gebunden an das geprüfte Objekt. EN: A found leftover, bound to the
/// inspected object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leftover {
    path: PathBuf,
    id: Identity,
}

impl Leftover {
    /// Binds `path` (without following links); only regular files are leftovers.
    #[must_use]
    pub fn bind(path: &Path) -> Option<Self> {
        let (kind, id, _) = observe(path).ok()?;
        (kind == Kind::File).then(|| Self {
            path: path.to_path_buf(),
            id,
        })
    }

    /// DE: Pfad des Rests. EN: Path of the leftover.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Does the leftover belong to the own account (UID = euid, #465)? The bound object is checked
    /// via a new handle. Replaced object or error: `false`.
    #[must_use]
    pub fn is_own(&self) -> bool {
        open_bound(&self.path).is_ok_and(|handle| {
            Identity::of(&handle).is_ok_and(|id| id == self.id) && owned(&handle)
        })
    }

    /// DE: Entfernt den Rest nur, wenn unter dem Namen noch dasselbe Objekt liegt.
    /// EN: Removes the leftover only if the same object is still under the name.
    ///
    /// # Errors
    /// [`crate::Error::Io`] (e.g. replaced or foreign owner, #465), [`crate::Error::InvalidInput`]
    /// `shared_directory` (foreign-writable directory).
    pub fn remove(&self) -> Result<()> {
        crate::fs_policy::ensure_unshared_parent(&self.path)?;
        let handle = open_bound(&self.path)?;
        if Identity::of(&handle)? != self.id {
            return Err(replaced().into());
        }
        // DE: Nur nachweislich Eigenes entfernen (Regel 10, #465). EN: Remove only what is provably own.
        if !owned(&handle) {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into());
        }
        // DE: Elternordner nicht fremd beschreibbar: der Name gehört nur dem eigenen Konto.
        // EN: Parent not foreign-writable: the name belongs to our own account only.
        if !is_own(&self.path, self.id) {
            return Err(replaced().into());
        }
        fs::remove_file(&self.path)?;
        Ok(())
    }
}

/// DE: Eigentümer des Handles ist das eigene Konto; jeder Fehler = nein. EN: Handle owner is the own
/// account; any error = no.
fn owned(handle: &File) -> bool {
    handle
        .metadata()
        .is_ok_and(|meta| meta.uid() == rustix::process::geteuid().as_raw())
}

/// Open without following links (`O_PATH`).
fn open_bound(path: &Path) -> std::io::Result<File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

#[cfg(test)]
#[path = "leftover_465_tests.rs"]
mod leftover_465_tests;
