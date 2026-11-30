//! DE: Main365-Identitaetspruefungen im gesperrten Linux-/Windows-Walker.
//! EN: Main365 identity checks in the protected Linux/Windows walker.
use super::{
    ConfidentialText, SkipReason, SkippedEntries, native_names::NativeNames,
    native_path::NativePath, paths, source_directory::Directory, source_directory_holds::Holds,
    source_entries::SourceEntries, source_metadata::Metadata,
};
use crate::{Error, Result, fs_identity::Identity};
use std::path::Path;

pub(super) fn collect_tree(
    root: &Path,
    prefix: &str,
    entries: &mut SourceEntries,
    skipped: &mut SkippedEntries,
) -> Result<()> {
    let root = NativePath::from_io_path(root)?;
    let metadata = Metadata::source_native(&root)?;
    if !metadata.is_dir() {
        return Err(Error::InvalidInput { field: "source" });
    }
    let expected = metadata.into_identity();
    let prefix = ConfidentialText::from_text(prefix)?;
    let mut held = Holds::new()?;
    collect_native(&root, &prefix, &expected, entries, skipped, &mut held)
}

pub(super) fn collect_tree_expected(
    root: &Path,
    prefix: &str,
    expected: &Identity,
    entries: &mut SourceEntries,
    skipped: &mut SkippedEntries,
) -> Result<()> {
    let root = NativePath::from_io_path(root)?;
    let prefix = ConfidentialText::from_text(prefix)?;
    let mut held = Holds::new()?;
    collect_native(&root, &prefix, expected, entries, skipped, &mut held)
}

fn collect_native(
    root: &NativePath,
    prefix: &ConfidentialText,
    expected: &Identity,
    entries: &mut SourceEntries,
    skipped: &mut SkippedEntries,
    held: &mut Holds,
) -> Result<()> {
    let directory = Directory::open(root, expected)?;
    held.retain(directory.file()?)?;
    let mut names = NativeNames::read(root, &directory)?;
    while names.current()?.is_some() {
        visit(
            root,
            directory.lookup(root)?,
            prefix.expose()?,
            &mut names,
            entries,
            skipped,
        )?;
        names.advance()?;
    }
    // DE: Wie bisher erst direkte Kinder, danach alphabetisch in gepruefte Ordner.
    // EN: Preserve direct children first, then alphabetical descent into checked directories.
    names.rewind();
    while let Some(name) = names.current()? {
        if names.directory()? {
            let child = NativePath::joined(root, name)?;
            let name = names.current_text()?.ok_or(Error::Crypto)?;
            let relative = ConfidentialText::joined(prefix.expose()?, name)?;
            let child_prefix = ConfidentialText::joined(relative.expose()?, "/")?;
            collect_native(
                &child,
                &child_prefix,
                names.current_identity()?,
                entries,
                skipped,
                held,
            )?;
        }
        names.advance()?;
    }
    Ok(())
}

fn visit(
    root: &NativePath,
    lookup: &NativePath,
    prefix: &str,
    names: &mut NativeNames,
    entries: &mut SourceEntries,
    skipped: &mut SkippedEntries,
) -> Result<()> {
    let name = names.current()?.ok_or(Error::Crypto)?;
    let Some(name_text) = names.current_text()? else {
        skipped.push(names.current_lossy(prefix)?, SkipReason::NonUtf8Name)?;
        return Ok(());
    };
    let relative = ConfidentialText::joined(prefix, name_text)?;
    if paths::validate_only(relative.expose()?).is_err() {
        skipped.push(relative, SkipReason::InvalidName)?;
        return Ok(());
    }
    let absolute = NativePath::joined(root, name)?;
    let lookup = NativePath::joined(lookup, name)?;
    let kind = Metadata::source_native(&lookup)?;
    if kind.is_symlink() {
        skipped.push(relative, SkipReason::Symlink)?;
    } else if kind.is_dir() || kind.is_file() {
        entries.push_native(
            relative.expose()?,
            &absolute,
            kind.is_dir(),
            if kind.is_file() { kind.bytes() } else { 0 },
        )?;
        if kind.is_dir() {
            let identity = kind.into_identity();
            names.set_directory_identity(identity.try_duplicate()?)?;
            entries.attach_identity(identity)?;
        } else {
            entries.attach_identity(kind.into_identity())?;
        }
    } else {
        skipped.push(relative, SkipReason::Special)?;
    }
    Ok(())
}
