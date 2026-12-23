//! Protection of the temporary output against replacement (#338): files keep a second handle, so
//! publishing, checking and cleanup work on our own object and not on whatever holds its name.

use std::fs::File;
use std::path::Path;

use crate::Result;
use crate::fs_identity::{Identity, is_own, release_name};
use crate::fsutil::{OutputFile, handle_of, open_new, open_unnamed};

/// Unnamed temporary file, else named (#338); named only in directories that are not
/// foreign-writable, because publishing and cleanup then work by name.
pub(super) fn new_file(temp: &Path) -> Result<OutputFile> {
    if let Some(file) = open_unnamed(temp)? {
        return Ok(file);
    }
    crate::fs_policy::ensure_unshared_parent(temp)?;
    Ok(open_new(temp)?)
}

/// DE: Offenes eigenes Objekt. EN: Open own object.
pub(crate) struct Guard {
    pub handle: File,
    pub id: Identity,
}

impl Guard {
    /// DE: Für eine Temporärdatei. EN: For a temporary file.
    pub(super) fn file(file: &OutputFile) -> Result<Self> {
        let handle = handle_of(file)?;
        let id = Identity::of(&handle)?;
        Ok(Self { handle, id })
    }
}

/// Cleanup after failure: only our own object. If it is already under the target name (failure
/// after publishing), it stays and only our own temporary name is removed. If it is under neither
/// name, the name was swapped: the content is emptied via the handle and the foreign name stays
/// untouched.
pub(super) fn cleanup(temp: &Path, target: &Path, guard: &Guard) {
    if is_own(temp, guard.id) {
        let _ = release_name(temp);
    } else if !is_own(target, guard.id) {
        let _ = guard.handle.set_len(0);
    }
}
