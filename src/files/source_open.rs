//! DE: Main365-Quellschutz mit gesperrten nativen Pfaden und SDK-Identitaeten.
//! EN: Main365 source protection with locked native paths and SDK identities.

use super::native_path::NativePath;
use crate::{Error, Result, fs_identity::Identity};
use std::fs::File;

pub(crate) fn changed() -> Error {
    Error::InvalidInput {
        field: "source_changed",
    }
}

pub(super) fn open_native(path: &NativePath, directory: bool) -> Result<File> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{CWD, Mode, OFlags, openat};
        let kind = if directory {
            OFlags::DIRECTORY
        } else {
            OFlags::NONBLOCK
        };
        openat(
            CWD,
            path.c_str()?,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | kind,
            Mode::empty(),
        )
        .map(File::from)
        .map_err(|error| match error {
            rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => changed(),
            other => std::io::Error::from(other).into(),
        })
    }
    #[cfg(windows)]
    {
        path.open_source(directory)
    }
}

pub(super) fn open_file_native(path: &NativePath, expected: &Identity, size: u64) -> Result<File> {
    let file = open_native(path, false)?;
    let actual = Identity::of(&file)?;
    #[cfg(windows)]
    if actual.is_reparse() {
        return Err(changed());
    }
    if !actual.matches_file(expected, size) {
        return Err(changed());
    }
    Ok(file)
}
