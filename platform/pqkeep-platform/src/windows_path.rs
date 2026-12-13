//! DE: Win32-Pfade ohne Dateisystemzugriff für lange geheime Ausgaben.
//! EN: Win32 paths without filesystem access for long secret outputs.

use std::ffi::OsString;
use std::io;
use std::path::{Component, Path, PathBuf, Prefix};

// DE: CreateFileW und CreateDirectoryW benötigen ohne Prozessrichtlinie einen Verbatim-Präfix.
// EN: CreateFileW and CreateDirectoryW need a verbatim prefix without process policy opt-in.
pub(crate) fn verbatim_path(path: &Path) -> io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let prefix = match absolute.components().next() {
        Some(Component::Prefix(prefix)) => prefix.kind(),
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    match prefix {
        Prefix::Disk(_) => {
            let mut name = OsString::from(r"\\?\");
            name.push(absolute.as_os_str());
            Ok(name.into())
        }
        Prefix::UNC(server, share) => {
            let mut name = OsString::from(r"\\?\UNC\");
            name.push(server);
            name.push(r"\");
            name.push(share);
            for component in absolute.components().skip(2) {
                name.push(r"\");
                name.push(component.as_os_str());
            }
            Ok(name.into())
        }
        Prefix::Verbatim(_) | Prefix::VerbatimDisk(_) | Prefix::VerbatimUNC(_, _) => Ok(absolute),
        Prefix::DeviceNS(_) => Err(io::ErrorKind::InvalidInput.into()),
    }
}
