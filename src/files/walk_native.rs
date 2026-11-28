//! DE: Linux-/Windows-Quellen ohne gewöhnliche native FS-/Traversal-Puffer.
//! EN: Linux/Windows sources without ordinary native FS/traversal buffers.
use super::{
    ConfidentialText, SkipReason, SkippedEntries, native_names::NativeNames,
    native_path::NativePath, paths, source_entries::SourceEntries, source_metadata::Metadata,
};
use crate::{Error, Result};
use std::path::Path;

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
    if !Metadata::read_native(root)?.is_dir() {
        return Err(Error::InvalidInput { field: "source" });
    }
    let mut names = NativeNames::read(root)?;
    while names.current()?.is_some() {
        if visit(root, prefix.expose()?, &names, entries, skipped)? {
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
            let name = names.current_text()?.ok_or(Error::Crypto)?;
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
    names: &NativeNames,
    entries: &mut SourceEntries,
    skipped: &mut SkippedEntries,
) -> Result<bool> {
    let name = names.current()?.ok_or(Error::Crypto)?;
    let Some(name_text) = names.current_text()? else {
        skipped.push(names.current_lossy(prefix)?, SkipReason::NonUtf8Name)?;
        return Ok(false);
    };
    let relative = ConfidentialText::joined(prefix, name_text)?;
    if paths::validate_only(relative.expose()?).is_err() {
        skipped.push(relative, SkipReason::InvalidName)?;
        return Ok(false);
    }
    let absolute = NativePath::joined(root, name)?;
    let kind = Metadata::read_native(&absolute)?;
    if kind.is_symlink() {
        skipped.push(relative, SkipReason::Symlink)?;
    } else if kind.is_dir() || kind.is_file() {
        entries.push_native(
            relative.expose()?,
            &absolute,
            kind.is_dir(),
            if kind.is_file() { kind.bytes() } else { 0 },
        )?;
        return Ok(kind.is_dir());
    } else {
        skipped.push(relative, SkipReason::Special)?;
    }
    Ok(false)
}
