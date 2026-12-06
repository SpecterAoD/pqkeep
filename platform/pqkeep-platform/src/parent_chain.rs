//! DE: Verifizierte Windows-Pfadvorgänger ohne Löschfreigabe festhalten.
//! EN: Hold verified Windows ancestors without delete sharing.

use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path},
};

/// DE: Jeden Pfadvorgänger von der Laufwerkswurzel her ohne Reparse-Folgen öffnen.
/// EN: Acquire each ancestor from the drive root without following reparse points.
///
/// # Errors
/// DE/EN: Ungültiger Pfad, Reparse-Punkt oder Freigabefehler / invalid path, reparse point or sharing error.
pub fn hold_ancestors(path: &Path) -> io::Result<Vec<File>> {
    let abs = std::path::absolute(path)?;
    let mut components = abs.components();
    if !matches!(components.next(), Some(Component::Prefix(p)) if matches!(p.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
        || !matches!(components.next(), Some(Component::RootDir))
        || components.any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let parent = abs.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let mut chain: Vec<_> = parent.ancestors().collect();
    chain.reverse();
    let mut held = Vec::with_capacity(chain.len());
    for dir in chain {
        let handle = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .custom_flags(0x0200_0000 | 0x0020_0000)
            .open(dir)?;
        let meta = handle.metadata()?;
        if !meta.is_dir() || meta.file_attributes() & 0x400 != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        held.push(handle);
    }
    Ok(held)
}
