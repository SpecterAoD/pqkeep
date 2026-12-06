//! DE: Exklusive Stagingdateien im gehaltenen Konfigurationsordner.
//! EN: Exclusive staging files in the held configuration directory.

use rustix::fs::{self as at, AtFlags, Mode, OFlags};
use std::ffi::OsStr;
use std::fs::{File, Permissions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

fn parent(path: &Path) -> io::Result<File> {
    let file = pqkeep_platform::open_parent(path)?;
    trusted(&file)?;
    Ok(file)
}

fn trusted(dir: &File) -> io::Result<()> {
    let meta = dir.metadata()?;
    if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o022 != 0 {
        return Err(ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn create(dir: &File, name: &OsStr) -> io::Result<File> {
    Ok(File::from(at::openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?))
}

fn owns(dir: &File, name: &OsStr, file: &File) -> io::Result<bool> {
    let meta = file.metadata()?;
    let entry = at::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    Ok(meta.dev() == entry.st_dev && meta.ino() == entry.st_ino)
}

fn cleanup(dir: &File, name: &OsStr, file: &File) {
    if trusted(dir).is_ok() && owns(dir, name, file).unwrap_or(false) {
        let _ = at::unlinkat(dir, name, AtFlags::empty());
    }
}

pub(super) fn write_atomic(path: &Path, content: &str, mode: u32) -> io::Result<()> {
    let target = path.file_name().ok_or(ErrorKind::InvalidInput)?;
    let dir = parent(path)?;
    for _ in 0..16 {
        let mut random = [0; 8];
        getrandom::fill(&mut random).map_err(|_| ErrorKind::Other)?;
        let temp = format!(".pqkeep-tmp-{:016x}", u64::from_ne_bytes(random));
        let name = OsStr::new(&temp);
        let mut file = match create(&dir, name) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let result = (|| {
            file.write_all(content.as_bytes())?;
            file.set_permissions(Permissions::from_mode(mode))?;
            file.sync_all()?;
            trusted(&dir)?;
            if !owns(&dir, name, &file)? {
                return Err(ErrorKind::InvalidData.into());
            }
            at::renameat(&dir, name, &dir, target)?;
            Ok(())
        })();
        if result.is_err() {
            cleanup(&dir, name, &file);
        }
        return result;
    }
    Err(ErrorKind::AlreadyExists.into())
}

pub(super) fn backup(path: &Path, base: &str) -> io::Result<(PathBuf, u32)> {
    let dir = parent(path)?;
    let name = path.file_name().ok_or(ErrorKind::InvalidInput)?;
    let source = at::openat(
        &dir,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut source = File::from(source);
    let meta = source.metadata()?;
    if !meta.is_file() {
        return Err(ErrorKind::InvalidData.into());
    }
    let mode = meta.permissions().mode() & 0o777;
    for candidate in std::iter::once(base.to_owned()).chain((2..100).map(|n| format!("{base}-{n}")))
    {
        let name = OsStr::new(&candidate);
        let mut file = match create(&dir, name) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let result = (|| {
            io::copy(&mut source, &mut file)?;
            file.set_permissions(Permissions::from_mode(mode))?;
            file.sync_all()?;
            Ok((path.with_file_name(candidate.clone()), mode))
        })();
        if result.is_err() {
            cleanup(&dir, name, &file);
        }
        return result;
    }
    Err(ErrorKind::AlreadyExists.into())
}

#[cfg(test)]
#[path = "linux_write_tests.rs"]
mod tests;
