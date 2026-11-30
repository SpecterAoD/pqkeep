//! DE: Schutzhandle aus vorab gesperrtem nativen Pfad, ohne std-Pfadkonversion.
//! EN: Guard handle from a prelocked native path, without std path conversion.

use super::native_path::NativePath;
use crate::Result;
use std::{fs::File, path::Path};

pub(super) fn directory(path: &Path) -> Result<File> {
    let path = NativePath::from_io_path(path)?;
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{CWD, Mode, OFlags, openat};
        openat(
            CWD,
            path.c_str()?,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map(File::from)
        .map_err(|error| std::io::Error::from(error).into())
    }
    #[cfg(windows)]
    {
        path.open_directory_guard()
    }
}
