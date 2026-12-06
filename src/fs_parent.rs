//! DE: Geöffneter Zielordner für gebundene Linux-Dateivorgänge.
//! EN: Open destination directory for anchored Linux file operations.

#[cfg(target_os = "linux")]
use std::fs::File;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
pub(crate) struct Parent(File);
#[cfg(windows)]
pub(crate) struct Parent {
    dir: PathBuf,
    _held: Vec<std::fs::File>,
}
#[cfg(not(any(windows, target_os = "linux")))]
pub(crate) struct Parent;

impl Parent {
    #[cfg(target_os = "linux")]
    pub(crate) fn handle(&self) -> &File {
        &self.0
    }

    pub(crate) fn read(&self, path: &Path) -> io::Result<std::fs::File> {
        #[cfg(target_os = "linux")]
        return pqkeep_platform::open_regular_at(
            &self.0,
            path.file_name().ok_or(ErrorKind::InvalidInput)?,
        );
        #[cfg(not(target_os = "linux"))]
        pqkeep_platform::open_regular_nofollow(&self.at(path)?)
    }

    pub(crate) fn link(&self, file: &std::fs::File, target: &Path) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        return pqkeep_platform::link_output(
            file,
            &self.0,
            target.file_name().ok_or(ErrorKind::InvalidInput)?,
        );
        #[cfg(windows)]
        return pqkeep_platform::publish_pending(file, &self.at(target)?, false);
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = (file, target);
            Err(ErrorKind::Unsupported.into())
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        Ok(Self(pqkeep_platform::open_parent(path)?))
    }

    #[cfg(windows)]
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let path = std::path::absolute(path)?;
        let held = pqkeep_platform::hold_ancestors(&path)?;
        let dir = path.parent().ok_or(ErrorKind::InvalidInput)?.to_owned();
        Ok(Self { dir, _held: held })
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    pub(crate) fn open(_path: &Path) -> io::Result<Self> {
        Err(ErrorKind::Unsupported.into())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn named(&self, replace: bool) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let meta = self.0.metadata()?;
        let uid = rustix::process::geteuid().as_raw();
        let trusted_owner = meta.uid() == uid || meta.uid() == 0;
        let shared = meta.mode() & 0o022 != 0;
        let sticky = meta.mode() & 0o1000 != 0;
        let protected_sticky = || {
            sticky
                && !replace
                && std::fs::read_to_string("/proc/sys/fs/protected_hardlinks")
                    .is_ok_and(|v| v.trim() == "1")
        };
        if trusted_owner && (!shared || protected_sticky()) {
            Ok(())
        } else {
            Err(ErrorKind::PermissionDenied.into())
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[allow(clippy::unused_self)] // DE/EN: Plattformvertrag / platform contract
    pub(crate) fn named(&self, _replace: bool) -> io::Result<()> {
        // DE: Ohne gebundene Erstellung und #412 keinen benannten Klartext anlegen.
        // EN: Refuse named staging until anchored creation and #412 are available.
        Err(ErrorKind::Unsupported.into())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn at(&self, path: &Path) -> io::Result<PathBuf> {
        let root = crate::fs_identity::handle_path(&self.0).ok_or(ErrorKind::Unsupported)?;
        Ok(root.join(path.file_name().ok_or(ErrorKind::InvalidInput)?))
    }

    #[cfg(windows)]
    pub(crate) fn at(&self, path: &Path) -> io::Result<PathBuf> {
        Ok(self
            .dir
            .join(path.file_name().ok_or(ErrorKind::InvalidInput)?))
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    pub(crate) fn at(&self, path: &Path) -> io::Result<PathBuf> {
        {
            let _ = path;
            Err(ErrorKind::Unsupported.into())
        }
    }
}
