//! DE: Verzeichnisnamen, Sortierung und Rekursionsrecords ohne gewöhnliche FS-Puffer.
//! EN: Directory names, sorting and recursion records without ordinary FS buffers.
use super::{
    ConfidentialText, SkipReason, SkippedEntries, confidential_os_text, native_directory,
    native_names::NativeNames, native_path::NativePath, paths, source_entries::SourceEntries,
    source_metadata::Metadata,
};
use crate::{Error, Result};
use std::{ffi::OsStr, os::unix::ffi::OsStrExt, path::Path};

pub(super) fn collect_tree(
    root: &Path,
    prefix: &str,
    entries: &mut SourceEntries,
    skipped: &mut SkippedEntries,
) -> Result<()> {
    let root = NativePath::from_path(root).map_err(|error| match error {
        Error::InvalidInput { field: "path" } => Error::Io(std::io::ErrorKind::InvalidInput),
        other => other,
    })?;
    let prefix = ConfidentialText::from_text(prefix)?;
    collect_native(&root, &prefix, entries, skipped)
}

fn collect_native(
    root: &NativePath,
    prefix: &ConfidentialText,
    entries: &mut SourceEntries,
    skipped: &mut SkippedEntries,
) -> Result<()> {
    if !Metadata::read(root.as_path()?)?.is_dir() {
        return Err(Error::InvalidInput { field: "source" });
    }
    let mut names = NativeNames::prepare()?;
    native_directory::visit(root, |name| names.push(name.to_bytes()))?;
    names.sort()?;
    while let Some(name) = names.current()? {
        if visit(root, prefix.expose()?, name, entries, skipped)? {
            names.set_directory()?;
        }
        names.advance()?;
    }
    // DE: Wie bisher erst alle direkten Kinder, danach Verzeichnisse alphabetisch.
    // EN: Preserve direct-child processing followed by alphabetical directory descent.
    names.rewind();
    while let Some(name) = names.current()? {
        if names.directory()? {
            let child = NativePath::joined(root, name)?;
            let name = name.c_str()?.to_str().map_err(|_| Error::Crypto)?;
            let relative = ConfidentialText::joined(prefix.expose()?, name)?;
            let child_prefix = ConfidentialText::joined(relative.expose()?, "/")?;
            collect_native(&child, &child_prefix, entries, skipped)?;
        }
        names.advance()?;
    }
    Ok(())
}

fn visit(
    root: &NativePath,
    prefix: &str,
    name: &NativePath,
    entries: &mut SourceEntries,
    skipped: &mut SkippedEntries,
) -> Result<bool> {
    let bytes = name.c_str()?.to_bytes();
    let Ok(name_text) = std::str::from_utf8(bytes) else {
        skipped.push(
            confidential_os_text::joined_lossy(prefix, OsStr::from_bytes(bytes))?,
            SkipReason::NonUtf8Name,
        )?;
        return Ok(false);
    };
    let relative = ConfidentialText::joined(prefix, name_text)?;
    if paths::validate_only(relative.expose()?).is_err() {
        skipped.push(relative, SkipReason::InvalidName)?;
        return Ok(false);
    }
    let absolute = NativePath::joined(root, name)?;
    let kind = Metadata::read(absolute.as_path()?)?;
    if kind.is_symlink() {
        skipped.push(relative, SkipReason::Symlink)?;
    } else if kind.is_dir() || kind.is_file() {
        entries.push(
            relative.expose()?,
            absolute.as_path()?,
            kind.is_dir(),
            if kind.is_file() { kind.bytes() } else { 0 },
        )?;
        return Ok(kind.is_dir());
    } else {
        skipped.push(relative, SkipReason::Special)?;
    }
    Ok(false)
}

#[cfg(test)]
#[path = "walk_linux_tests.rs"]
mod tests;
