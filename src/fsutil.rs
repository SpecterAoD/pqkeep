//! Shared file helpers for atomic writing: temporary name in the target directory, creation with
//! `create_new` (0600), publishing without overwriting via hard link, fsync of the directory.

use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::crypto::rng;
use crate::envelope::hex_encode;
use crate::fs_identity::{
    Identity, is_own, link_handle, release_name, rename_noreplace, replaced, verify,
};
use crate::{Error, Result};

// DE: Nur Lib-Tests erhalten einen Wrapper. EN: Only lib tests receive a wrapper.
#[cfg(not(test))]
pub(crate) type OutputFile = fs::File;
#[cfg(test)]
use crate::fault_io_tests::{Point, checkpoint};
#[cfg(test)]
pub(crate) use crate::fault_writer_tests::OutputFile;

/// Temporary name `.<name>.tmp-<random>` next to `path`.
///
/// # Errors
/// DE/EN: [`Error::InvalidInput`] (`path` ohne Dateinamen / without file name), [`Error::Rng`].
pub(crate) fn temp_path(path: &Path) -> Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or(Error::InvalidInput { field: "path" })?;
    let suffix = hex_encode(&rng::array::<8>()?);
    let mut temp = std::ffi::OsString::from(".");
    temp.push(name);
    temp.push(format!(".tmp-{suffix}"));
    Ok(path.with_file_name(temp))
}

/// DE: Neue Datei, darf nicht existieren (Linux 0600). EN: New file, must not exist (Linux 0600).
pub(crate) fn open_new(path: &Path) -> std::io::Result<OutputFile> {
    #[cfg(test)]
    checkpoint(path, Point::BeforeOpen)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    options.mode(0o600);
    let file = options.open(path)?;
    #[cfg(test)]
    let file = OutputFile::new(file, path);
    Ok(file)
}

/// Unnamed file (`O_TMPFILE`) in the directory of `pseudo` – no named leftover after a kill or crash
/// (#338). `Ok(None)` if the file system cannot or the file could not be published via its
/// descriptor; the caller then uses [`open_new`]. `pseudo` (the temporary name) only serves tests
/// and messages.
#[allow(clippy::unnecessary_wraps)] // DE/EN: Fehler nur über Test-Haltepunkte / errors only via test checkpoints
pub(crate) fn open_unnamed(pseudo: &Path) -> std::io::Result<Option<OutputFile>> {
    use rustix::fs::{CWD, Mode, OFlags, openat};
    #[cfg(test)]
    if NAMED_ONLY.with(std::cell::Cell::get) {
        return Ok(None);
    }
    #[cfg(test)]
    checkpoint(pseudo, Point::BeforeOpen)?;
    let dir = pseudo
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let flags = OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC;
    let Ok(fd) = openat(CWD, dir, flags, Mode::from_raw_mode(0o600)) else {
        return Ok(None);
    };
    let file = fs::File::from(fd);
    if crate::fs_identity::handle_path(&file).is_none() {
        return Ok(None);
    }
    #[cfg(test)]
    let file = OutputFile::new(file, pseudo);
    Ok(Some(file))
}

#[cfg(test)]
thread_local! {
    static NAMED_ONLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// DE: Nur Tests: benannte Temporärdateien erzwingen (wie auf Dateisystemen ohne `O_TMPFILE`),
/// solange der Rückgabewert lebt. EN: Tests only: force named temporary files (as on file systems
/// without `O_TMPFILE`) while the returned value lives.
#[cfg(test)]
pub(crate) fn named_temps_only() -> impl Drop {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            NAMED_ONLY.with(|f| f.set(false));
        }
    }
    NAMED_ONLY.with(|f| f.set(true));
    Reset
}

/// DE: Zweites Handle auf die geschriebene Datei, um sie unabhängig vom Namen zu veröffentlichen
/// und zu prüfen (#338). EN: Second handle to the written file to publish and verify it
/// independent of its name (#338).
pub(crate) fn handle_of(file: &OutputFile) -> std::io::Result<fs::File> {
    #[cfg(not(test))]
    return file.try_clone();
    #[cfg(test)]
    file.try_clone_file()
}

/// DE: Veröffentlicht die über `handle` offene Datei `temp` als `path`, ohne zu überschreiben.
/// EN: Publishes the file `temp`, open via `handle`, as `path` without overwriting.
pub(crate) fn publish_no_overwrite(
    temp: &Path,
    handle: &fs::File,
    path: &Path,
) -> std::io::Result<()> {
    publish(temp, handle, path, true)
}

/// DE: Rekey: ohne Hardlinks kein unsicherer Fallback. EN: Rekey: no weak fallback without links.
pub(crate) fn publish_no_overwrite_strict(
    temp: &Path,
    handle: &fs::File,
    path: &Path,
) -> std::io::Result<()> {
    publish(temp, handle, path, false)
}

/// DE: Linux: über den Deskriptor verlinken, sonst über den Namen. EN: Link via descriptor or name.
fn link(temp: &Path, handle: &fs::File, path: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if crate::fs_test_switches::no_hard_links() {
        return Err(std::io::Error::from_raw_os_error(libc::EPERM));
    }
    if link_handle(handle, path)? {
        return Ok(());
    }
    fs::hard_link(temp, path)
}

/// File system without hard links? Linux reports `EPERM` on vfat instead of `EOPNOTSUPP`.
fn no_hard_links(error: &std::io::Error) -> bool {
    error.kind() == ErrorKind::Unsupported || error.raw_os_error() == Some(libc::EPERM)
}

fn publish(
    temp: &Path,
    handle: &fs::File,
    path: &Path,
    allow_fallback: bool,
) -> std::io::Result<()> {
    let id = Identity::of(handle)?;
    #[cfg(test)]
    checkpoint(temp, Point::BeforePublish)?;
    #[cfg(test)]
    let linked = checkpoint(temp, Point::BeforeHardLink).and_then(|()| link(temp, handle, path));
    #[cfg(not(test))]
    let linked = link(temp, handle, path);
    match linked {
        Ok(()) => {
            #[cfg(test)]
            checkpoint(temp, Point::AfterPublish)?;
            // DE: FAT kann die ID beim Rename ändern: aktuelle Handle-ID prüfen. Bei Abweichung
            //     Fehler melden, aber nichts unter dem Zielnamen entfernen (#358).
            // EN: FAT may change the ID on rename: check the current handle ID. On mismatch,
            //     report an error but remove nothing under the target name (#358).
            verify(path, Identity::of(handle)?)?;
            #[cfg(test)]
            checkpoint(temp, Point::BeforeRemoveFile)?;
            // DE: Nur den eigenen Temporärnamen entfernen. EN: Only remove our own temporary name.
            if is_own(temp, id) {
                release_name(temp)?;
            }
            Ok(())
        }
        // DE: Dateisysteme ohne Hardlinks (z. B. FAT): Umbenennen ohne Ersetzen, danach prüfen.
        // EN: File systems without hard links (e.g. FAT): rename without replacing, then verify.
        Err(e) if allow_fallback && no_hard_links(&e) => {
            if path.exists() {
                return Err(ErrorKind::AlreadyExists.into());
            }
            #[cfg(test)]
            checkpoint(temp, Point::BeforeRename)?;
            if !is_own(temp, id) {
                return Err(replaced());
            }
            rename_noreplace(temp, path)?;
            #[cfg(test)]
            checkpoint(path, Point::AfterPublish)?;
            verify(path, Identity::of(handle)?)
        }
        Err(e) => Err(e),
    }
}

/// DE: fsync des Elternordners (best effort). EN: fsync of the parent directory (best effort).
pub(crate) fn sync_dir(path: &Path) {
    #[cfg(test)]
    if checkpoint(path, Point::BeforeDirSync).is_err() {
        return;
    }
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // DE: Best effort: Ordnereintrag dauerhaft machen. EN: Best effort: persist the dir entry.
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
}
