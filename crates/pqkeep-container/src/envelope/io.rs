//! File access: reading with a size limit and permission check, atomic writing via a temporary file
//! in the target directory. Without overwriting, publishing uses `hard_link` (fails atomically if
//! the target exists); with explicit overwriting, `rename`. Mode 0600, fsync of file and directory.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use super::keyfile::{KeyFile, MAX_FILE_BYTES};
use crate::crypto::KeyAlgorithm;
use crate::fs_identity::{Identity, is_own, release_name, replaced, verify};
use crate::fsutil::{
    OutputFile, handle_of, open_new, publish_no_overwrite, publish_no_overwrite_strict, sync_dir,
    temp_path,
};
use crate::io::source_open::open_regular;
use crate::{Error, Result};

#[cfg(any(test, feature = "test-support"))]
use crate::test_support::faults::{Point, checkpoint};

/// Warning when loading (not an error).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileWarning {
    /// File readable by group/others (Linux).
    PermissiveMode {
        /// Permission bits.
        mode: u32,
    },
}

/// Write without/with overwriting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Overwrite {
    /// Existing target → error.
    No,
    /// Existing target is replaced (after user confirmation).
    Yes,
}

/// Saves the key file atomically.
///
/// # Errors
/// [`Error::Io`] (u. a. `AlreadyExists`), [`Error::Rng`].
pub fn save(key: &KeyFile, path: &Path, overwrite: Overwrite) -> Result<()> {
    write_secret(path, key.to_json()?.as_bytes(), overwrite)
}

/// Loads and validates a key file; returns warnings (e.g. permissive mode).
///
/// # Errors
/// [`Error::Io`], [`Error::InvalidInput`], [`Error::Unsupported`], [`Error::KdfParams`].
pub fn load(path: &Path, known: &[KeyAlgorithm]) -> Result<(KeyFile, Vec<FileWarning>)> {
    let file = open_regular(path)?;
    let warnings = permission_warnings(&file)?;
    let text = read_bounded(file)?;
    Ok((KeyFile::from_json(&text, known)?, warnings))
}

/// Reads at most 64 KiB + 1 as text.
///
/// # Errors
/// [`Error::Io`], [`Error::InvalidInput`] (`file`).
pub fn read_limited(path: &Path) -> Result<String> {
    read_bounded(open_regular(path)?)
}

fn read_bounded(file: File) -> Result<String> {
    let mut text = String::new();
    // Read at most limit + 1 (no TOCTOU via the file size).
    let limit = u64::try_from(MAX_FILE_BYTES + 1).unwrap_or(u64::MAX);
    file.take(limit)
        .read_to_string(&mut text)
        .map_err(|_| Error::InvalidInput { field: "file" })?;
    Ok(text)
}

pub(super) fn permission_warnings(file: &File) -> Result<Vec<FileWarning>> {
    use std::os::unix::fs::PermissionsExt;
    let mode = file.metadata()?.permissions().mode() & 0o777;
    // The mask is clearer than `trailing_zeros`.
    #[allow(clippy::verbose_bit_mask)]
    Ok(if mode & 0o077 == 0 {
        Vec::new()
    } else {
        vec![FileWarning::PermissiveMode { mode }]
    })
}

/// Writes `data` atomically to `path`.
///
/// # Errors
/// [`Error::Io`] (e.g. `AlreadyExists` without overwrite).
pub fn write_atomic(path: &Path, data: &[u8], overwrite: Overwrite) -> Result<()> {
    write_atomic_inner(path, data, overwrite, false, false)
}

/// Like [`write_atomic`] for secret key files: refused if
/// others could read the file (FAT masks, review #440).
pub(super) fn write_secret(path: &Path, data: &[u8], overwrite: Overwrite) -> Result<()> {
    write_atomic_inner(path, data, overwrite, false, true)
}

/// New rekey output/backup
/// (secret), no FAT fallback.
pub(super) fn write_atomic_strict(path: &Path, data: &[u8]) -> Result<()> {
    write_atomic_inner(path, data, Overwrite::No, true, true)
}

fn write_atomic_inner(
    path: &Path,
    data: &[u8],
    overwrite: Overwrite,
    strict: bool,
    secret: bool,
) -> Result<()> {
    let temp = temp_path(path)?;
    write_temp(&temp, path, data, overwrite, (strict, secret))
}

fn write_temp(
    temp: &Path,
    path: &Path,
    data: &[u8],
    overwrite: Overwrite,
    (strict, secret): (bool, bool),
) -> Result<()> {
    // Named staging and replacing only in directories that are not foreign-writable (#338).
    crate::fs_policy::ensure_unshared_parent(path)?;
    // Only clean up after successful create_new: collisions are not our files.
    let file = open_new(temp)?;
    let handle = handle_of(&file)?;
    let id = Identity::of(&handle)?;
    let private = |()| {
        if secret {
            crate::fs_policy::ensure_private(&handle.metadata()?)
        } else {
            Ok(())
        }
    };
    let result = private(())
        .and_then(|()| write_and_publish(file, &handle, temp, path, data, overwrite, strict));
    if result.is_err() {
        // Clean up; errors here are secondary.
        #[cfg(any(test, feature = "test-support"))]
        if checkpoint(temp, Point::BeforeRemoveFile).is_err() {
            return result;
        }
        discard(temp, id);
    }
    result
}

/// Removes only our own, still open object, by name in a directory that is not foreign-writable.
pub(crate) fn discard(temp: &Path, id: Identity) {
    if is_own(temp, id) {
        let _ = release_name(temp);
    }
}

#[cfg(test)]
#[path = "io_owner_tests.rs"]
mod owner_tests;
#[cfg(test)]
#[path = "io_race_338_tests.rs"]
mod race_338_tests;

fn write_and_publish(
    mut file: OutputFile,
    handle: &File,
    temp: &Path,
    path: &Path,
    data: &[u8],
    overwrite: Overwrite,
    strict: bool,
) -> Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    checkpoint(temp, Point::AfterTempCreate)?;
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    match overwrite {
        Overwrite::Yes => {
            let id = Identity::of(handle)?;
            #[cfg(any(test, feature = "test-support"))]
            checkpoint(temp, Point::BeforePublish)?;
            #[cfg(any(test, feature = "test-support"))]
            checkpoint(temp, Point::BeforeRename)?;
            // Only rename our own object and verify afterwards (#338).
            if !is_own(temp, id) {
                return Err(replaced().into());
            }
            fs::rename(temp, path)?;
            #[cfg(any(test, feature = "test-support"))]
            checkpoint(path, Point::AfterPublish)?;
            // FAT may change the ID on rename; verify the live handle's current ID.
            verify(path, Identity::of(handle)?)?;
        }
        Overwrite::No if strict => publish_no_overwrite_strict(temp, handle, path)?,
        Overwrite::No => publish_no_overwrite(temp, handle, path)?,
    }
    sync_dir(path);
    Ok(())
}
