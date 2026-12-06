//! DE: Identität eines Restes über die Rückfrage hinweg festhalten.
//! EN: Hold a leftover's identity across confirmation.

#[cfg(target_os = "linux")]
use std::{fs, os::unix::fs::MetadataExt, path::Path, sync::Arc};
use std::{io, path::PathBuf};

pub(super) struct Candidate {
    pub path: PathBuf,
    #[cfg(any(windows, target_os = "linux"))]
    file: std::fs::File,
    #[cfg(windows)]
    _parents: Vec<std::fs::File>,
    #[cfg(windows)]
    absolute: PathBuf,
    #[cfg(target_os = "linux")]
    parent: Arc<fs::File>,
}

#[cfg(target_os = "linux")]
pub(super) fn parent(dir: &Path) -> io::Result<Arc<fs::File>> {
    Ok(Arc::new(pqkeep_platform::open_directory(dir)?))
}

#[cfg(target_os = "linux")]
pub(super) fn via(file: &fs::File) -> io::Result<PathBuf> {
    use std::os::fd::AsRawFd;
    let path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
    if same(&path.metadata()?, &file.metadata()?) {
        Ok(path)
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

#[cfg(target_os = "linux")]
fn same(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(target_os = "linux")]
pub(super) fn inspect(path: PathBuf, parent: &Arc<fs::File>) -> io::Result<Candidate> {
    acquire(path, parent, true)
}

#[cfg(target_os = "linux")]
pub(super) fn acquire(
    path: PathBuf,
    parent: &Arc<fs::File>,
    require_age: bool,
) -> io::Result<Candidate> {
    use rustix::fs::{Mode, OFlags, openat};
    let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
    let file = fs::File::from(openat(
        &**parent,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let meta = file.metadata()?;
    let anchored = via(parent)?.join(name);
    if !(meta.is_file() || meta.is_dir())
        || !super::own(&meta)
        || !same(&anchored.symlink_metadata()?, &meta)
        || (require_age && !super::old_enough(&anchored, &meta))
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Candidate {
        path,
        file,
        parent: Arc::clone(parent),
    })
}

#[cfg(target_os = "linux")]
fn trusted_tree(path: &Path, device: u64) -> io::Result<bool> {
    let mut stack = vec![path.to_path_buf()];
    let mut seen = 0;
    while let Some(entry) = stack.pop() {
        seen += 1;
        let m = entry.symlink_metadata()?;
        if seen > super::MAX_ENTRIES
            || m.dev() != device
            || !super::own(&m)
            || !(m.is_dir() || m.is_file())
            || m.mode() & 0o022 != 0
        {
            return Ok(false);
        }
        if m.is_dir() {
            for child in fs::read_dir(entry)? {
                stack.push(child?.path());
                if stack.len() > super::MAX_ENTRIES {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

#[cfg(windows)]
pub(super) fn inspect_windows(path: PathBuf) -> io::Result<Candidate> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    let absolute = std::path::absolute(&path)?;
    let parents = pqkeep_platform::hold_ancestors(&absolute)?;
    let file = std::fs::File::options()
        .read(true)
        .share_mode(1 | 4)
        .custom_flags(0x0200_0000 | 0x0020_0000)
        .open(&absolute)?;
    let meta = file.metadata()?;
    if meta.file_attributes() & 0x400 != 0
        || !(meta.is_dir() || meta.is_file())
        || !super::old_enough(&absolute, &meta)
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Candidate {
        path,
        absolute,
        file,
        _parents: parents,
    })
}

impl Candidate {
    #[cfg(target_os = "linux")]
    pub(super) fn remove(&self) -> io::Result<()> {
        self.remove_checked(true)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn remove_checked(&self, require_age: bool) -> io::Result<()> {
        let dir = self.parent.metadata()?;
        let uid = rustix::process::geteuid().as_raw();
        if (dir.uid() != uid && dir.uid() != 0) || dir.mode() & 0o022 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let name = self.path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let anchor = via(&self.parent)?.join(name);
        let meta = anchor.symlink_metadata()?;
        if !same(&meta, &self.file.metadata()?)
            || !trusted_tree(&anchor, dir.dev())?
            || (require_age && !super::old_enough(&anchor, &meta))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if meta.is_dir() {
            fs::remove_dir_all(anchor)
        } else {
            rustix::fs::unlinkat(&*self.parent, name, rustix::fs::AtFlags::empty())?;
            Ok(())
        }
    }

    #[cfg(windows)]
    pub(super) fn remove(&self) -> io::Result<()> {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        let current = std::fs::File::options()
            .access_mode(0x8000_0000 | 0x0001_0000 | 0x0002_0000)
            .share_mode(1)
            .custom_flags(0x0200_0000 | 0x0020_0000)
            .open(&self.absolute)?;
        let meta = current.metadata()?;
        if pqkeep_platform::file_id(&current)? != pqkeep_platform::file_id(&self.file)?
            || meta.file_attributes() & 0x400 != 0
            || !pqkeep_platform::is_private_own(&current)?
            || !super::old_enough(&self.absolute, &meta)
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // DE: Nichtleere Ordner bleiben liegen. EN: Nonempty directories are retained.
        pqkeep_platform::delete_on_close(&current)
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    pub(super) fn remove(&self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
