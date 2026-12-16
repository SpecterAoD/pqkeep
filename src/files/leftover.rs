//! DE: Reste früherer Läufe gebunden entfernen (#338 Teil 4): Beim Finden wird die Identität des
//! Objekts festgehalten; beim Entfernen wird es ohne Link-Folgen neu geöffnet und nur bei gleicher
//! Identität gelöscht. Linux: nur in nicht fremd beschreibbaren Ordnern, Ordnerinhalt über das
//! Handle (`/proc/self/fd/N`). Windows: Handle ohne „Löschen teilen“ (nicht umbenennbar), Löschen
//! über das Handle.
//! EN: Remove leftovers of earlier runs bound to the inspected object (#338 part 4): finding records
//! the object's identity; removal reopens it without following links and deletes only with the same
//! identity. Linux: only in directories that are not foreign-writable, directory content via the
//! handle (`/proc/self/fd/N`). Windows: handle without delete sharing (cannot be renamed), deletion
//! via the handle.

use std::fs::{self, File};
use std::path::{Path, PathBuf};

use super::source_open::{Kind, observe};
use crate::Result;
use crate::fs_identity::{Identity, clear_dir};

/// DE: Ein gefundener Rest, gebunden an das geprüfte Objekt. EN: A found leftover, bound to the
/// inspected object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leftover {
    path: PathBuf,
    id: Identity,
    dir: bool,
}

impl Leftover {
    /// DE: Bindet `path` (ohne Link-Folgen); Links und Sonderdateien sind nie Reste.
    /// EN: Binds `path` (without following links); links and special files are never leftovers.
    #[must_use]
    pub fn bind(path: &Path) -> Option<Self> {
        let (kind, id, _) = observe(path).ok()?;
        let dir = match kind {
            Kind::Dir => true,
            Kind::File => false,
            Kind::Link | Kind::Other => return None,
        };
        Some(Self {
            path: path.to_path_buf(),
            id,
            dir,
        })
    }

    /// DE: Pfad des Rests. EN: Path of the leftover.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// DE: Gehört der Rest dem eigenen Konto? Geprüft wird das gebundene Objekt über ein neues Handle
    /// (Linux: UID = euid, Windows: Eigentümer-SID = Token-Benutzer oder Standard-Eigentümer, #465).
    /// Ausgetauschtes Objekt oder Fehler: `false`.
    /// EN: Does the leftover belong to the own account? The bound object is checked via a new handle
    /// (Linux: UID = euid, Windows: owner SID = token user or default owner, #465). Replaced object or
    /// error: `false`.
    #[must_use]
    pub fn is_own(&self) -> bool {
        open_bound(&self.path, self.dir).is_ok_and(|handle| {
            Identity::of(&handle).is_ok_and(|id| id == self.id) && owned(&handle)
        })
    }

    /// DE: Entfernt den Rest nur, wenn unter dem Namen noch dasselbe Objekt liegt.
    /// EN: Removes the leftover only if the same object is still under the name.
    ///
    /// # Errors
    /// DE/EN: [`crate::Error::Io`] (u. a. ausgetauscht oder fremder Eigentümer / e.g. replaced or
    /// foreign owner, #465), unter Linux
    /// [`crate::Error::InvalidInput`] `shared_directory` (fremd beschreibbarer Ordner /
    /// foreign-writable directory).
    pub fn remove(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        crate::fs_policy::ensure_unshared_parent(&self.path)?;
        let handle = open_bound(&self.path, self.dir)?;
        if Identity::of(&handle)? != self.id {
            return Err(crate::fs_identity::replaced().into());
        }
        // DE: Nur nachweislich Eigenes entfernen (Regel 10, #465). EN: Remove only what is provably own.
        if !owned(&handle) {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into());
        }
        #[cfg(target_os = "linux")]
        {
            let via = crate::fs_identity::handle_path(&handle);
            if self.dir {
                clear_dir(via.as_deref().unwrap_or(&self.path));
            }
            // DE: Elternordner nicht fremd beschreibbar: der Name gehört nur dem eigenen Konto.
            // EN: Parent not foreign-writable: the name belongs to our own account only.
            if !crate::fs_identity::is_own(&self.path, self.id) {
                return Err(crate::fs_identity::replaced().into());
            }
            if self.dir {
                fs::remove_dir(&self.path)?;
            } else {
                fs::remove_file(&self.path)?;
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            if self.dir {
                clear_dir(&self.path);
            }
            pqkeep_platform::delete_on_close(&handle)?;
            Ok(())
        }
    }
}

/// DE: Eigentümer des Handles ist das eigene Konto; jeder Fehler = nein. EN: Handle owner is the own
/// account; any error = no.
#[cfg(target_os = "linux")]
fn owned(handle: &File) -> bool {
    use std::os::unix::fs::MetadataExt;
    handle
        .metadata()
        .is_ok_and(|meta| meta.uid() == rustix::process::geteuid().as_raw())
}

#[cfg(windows)]
fn owned(handle: &File) -> bool {
    pqkeep_platform::owned_by_me(handle).unwrap_or(false)
}

/// DE: Ohne Link-Folgen öffnen (Linux `O_PATH`, Windows ohne „Löschen teilen“, mit DELETE).
/// EN: Open without following links (Linux `O_PATH`, Windows without delete sharing, with DELETE).
fn open_bound(path: &Path, dir: bool) -> std::io::Result<File> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let kind = if dir { libc::O_DIRECTORY } else { 0 };
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC | kind)
            .open(path)
    }
    #[cfg(windows)]
    {
        use crate::fs_identity::windows::{DELETE, READ_ATTRIBUTES, READ_CONTROL, SHARE_NO_DELETE};
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        // DE/EN: FILE_FLAG_OPEN_REPARSE_POINT (+ BACKUP_SEMANTICS nur für Ordner / only for directories)
        let flags = if dir {
            0x0020_0000 | 0x0200_0000
        } else {
            0x0020_0000
        };
        let file = fs::OpenOptions::new()
            .access_mode(READ_ATTRIBUTES | READ_CONTROL | DELETE)
            .share_mode(SHARE_NO_DELETE)
            .custom_flags(flags)
            .open(path)?;
        // DE/EN: FILE_ATTRIBUTE_REPARSE_POINT
        if file.metadata()?.file_attributes() & 0x400 != 0 {
            return Err(crate::fs_identity::replaced());
        }
        Ok(file)
    }
}

#[cfg(test)]
#[path = "leftover_465_tests.rs"]
mod leftover_465_tests;
