//! DE: Einlesen der Quelle: Einzeldatei oder Ordner (rekursiv, sortiert und damit
//! reproduzierbar). Symlinks werden nie verfolgt. Symlinks, Geräte/Pipes, Namen
//! ohne gültiges UTF-8 und nicht portable Namen werden übersprungen und gemeldet.
//!
//! EN: Reading the source: single file or directory (recursive, sorted and thus
//! reproducible). Symlinks are never followed. Symlinks, devices/pipes, names
//! without valid UTF-8 and non-portable names are skipped and reported.

#[cfg(target_os = "linux")]
use super::walk_linux::collect_tree;
#[cfg(windows)]
use super::walk_native::collect_tree;
#[cfg(not(any(target_os = "linux", windows)))]
use std::fs;
use std::path::Path;
#[cfg(not(any(target_os = "linux", windows)))]
use std::path::PathBuf;

use super::paths::{self, MAX_ENTRIES};
use super::source_entries::SourceEntries;
use super::{ConfidentialText, SkippedEntries};
use crate::{Error, Result};

/// DE: Grund für das Überspringen. EN: Reason for skipping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SkipReason {
    /// DE: Symbolischer Link. EN: Symbolic link.
    Symlink,
    /// DE: Gerät, Pipe, Socket. EN: Device, pipe, socket.
    Special,
    /// DE: Name ist kein gültiges UTF-8. EN: Name is not valid UTF-8.
    NonUtf8Name,
    /// DE: Name nicht portabel (z. B. „CON“, „a:b“, zu lang/tief).
    /// EN: Name not portable (e.g. "CON", "a:b", too long/deep).
    InvalidName,
}

/// DE: Einzeldatei als einziger Eintrag (Name muss portabel sein).
/// EN: Single file as the only entry (name must be portable).
pub(crate) fn collect_file(path: &Path) -> Result<SourceEntries> {
    let mut entries = SourceEntries::prepare()?;
    collect_file_into(path, &mut entries)?;
    Ok(entries)
}

fn collect_file_into(path: &Path, entries: &mut SourceEntries) -> Result<()> {
    let meta = super::source_metadata::Metadata::read_source(path)?;
    if !meta.is_file() {
        return Err(Error::InvalidInput { field: "source" });
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(Error::InvalidInput { field: "path" })?;
    paths::validate_only(name)?;
    entries.push(name, path, false, meta.bytes())?;
    entries.attach_identity(meta.into_identity())
}

/// DE: Ordner rekursiv; der Ordner selbst ist nicht Teil des Archivs.
/// EN: Directory recursively; the directory itself is not part of the archive.
pub(crate) fn collect_dir(root: &Path) -> Result<(SourceEntries, SkippedEntries)> {
    let (mut entries, mut skipped) = (SourceEntries::prepare()?, SkippedEntries::default());
    collect_tree(root, "", &mut entries, &mut skipped)?;
    entries.sort()?;
    Ok((entries, skipped))
}

/// DE: Mehrere Quellen als ein Archiv (Mehrfachauswahl): Jede Quelle wird ein oberster Eintrag,
/// Ordner samt Inhalt. Gleiche Namen (ohne Groß-/Kleinschreibung) → Abbruch; eine ausgewählte
/// Verknüpfung wird übersprungen und gemeldet.
/// EN: Several sources as one archive (multi-selection): each source becomes a top-level entry,
/// directories with their content. Equal names (ignoring case) → abort; a selected symlink is
/// skipped and reported.
pub(crate) fn collect_many(sources: &[&Path]) -> Result<(SourceEntries, SkippedEntries)> {
    if sources.is_empty() || sources.len() as u64 > MAX_ENTRIES {
        return Err(Error::InvalidInput { field: "source" });
    }
    let (mut entries, mut skipped) = (SourceEntries::prepare()?, SkippedEntries::default());
    let mut names = paths::PathSet::default();
    for src in sources {
        let name = src
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::InvalidInput { field: "path" })?;
        paths::validate_only(name)?;
        if let Err(error) = names.insert(&[name], true) {
            return Err(match error {
                Error::InvalidInput { .. } => Error::InvalidInput { field: "duplicate" },
                other => other,
            });
        }
        let kind = super::source_metadata::Metadata::read_source(src)?;
        if kind.is_symlink() {
            skipped.push(ConfidentialText::from_text(name)?, SkipReason::Symlink)?;
        } else if kind.is_dir() {
            entries.push(name, src, true, 0)?;
            let expected = kind.into_identity();
            entries.attach_identity(expected.try_duplicate()?)?;
            let prefix = ConfidentialText::joined(name, "/")?;
            super::walk_native::collect_tree_expected(
                src,
                prefix.expose()?,
                &expected,
                &mut entries,
                &mut skipped,
            )?;
        } else {
            collect_file_into(src, &mut entries)?;
        }
    }
    entries.sort()?;
    Ok((entries, skipped))
}

/// DE: Wie [`collect_many`], aber alles unter dem obersten Ordner `root` (#315: zufälliger äußerer
/// Name, der Containername bleibt im Archiv erhalten).
/// EN: Like [`collect_many`], but everything below the top-level directory `root` (#315: random
/// outer name, the container name is kept in the archive).
pub(crate) fn collect_under(
    sources: &[&Path],
    root: &str,
) -> Result<(SourceEntries, SkippedEntries)> {
    if paths::validate(root)?.len() != 1 {
        return Err(Error::InvalidInput { field: "path" });
    }
    let (mut entries, skipped) = collect_many(sources)?;
    entries.prepend_all(root)?;
    entries.push(root, Path::new(""), true, 0)?;
    entries.sort()?;
    Ok((entries, skipped))
}

/// DE: Inhalt von `root` mit Präfix `base` anhängen. EN: Append the content of `root` with prefix `base`.
#[cfg(not(any(target_os = "linux", windows)))]
fn collect_tree(
    root: &Path,
    base: &str,
    entries: &mut SourceEntries,
    skipped: &mut SkippedEntries,
) -> Result<()> {
    if !super::source_metadata::Metadata::read(root)?.is_dir() {
        return Err(Error::InvalidInput { field: "source" });
    }
    let mut stack = vec![(root.to_path_buf(), ConfidentialText::from_text(base)?)];
    while let Some((dir, prefix)) = stack.pop() {
        let mut children: Vec<_> = fs::read_dir(&dir)?.collect::<std::io::Result<_>>()?;
        children.sort_by_key(fs::DirEntry::file_name);
        // DE: Umgekehrt auf den Stapel, damit die Reihenfolge alphabetisch bleibt.
        // EN: Pushed in reverse so that the order stays alphabetical.
        let mut subdirs = Vec::new();
        for child in children {
            visit(&child, prefix.expose()?, entries, skipped, &mut subdirs)?;
            if entries.len() as u64 > MAX_ENTRIES {
                return Err(Error::InvalidInput { field: "entries" });
            }
        }
        stack.extend(subdirs.into_iter().rev());
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", windows)))]
fn visit(
    child: &fs::DirEntry,
    prefix: &str,
    entries: &mut SourceEntries,
    skipped: &mut SkippedEntries,
    subdirs: &mut Vec<(PathBuf, ConfidentialText)>,
) -> Result<()> {
    let name = child.file_name();
    let mut skip = |reason| {
        skipped.push(
            super::confidential_os_text::joined_lossy(prefix, &name)?,
            reason,
        )?;
        Ok(())
    };
    let Some(name) = name.to_str() else {
        return skip(SkipReason::NonUtf8Name);
    };
    let rel = ConfidentialText::joined(prefix, name)?;
    if paths::validate_only(rel.expose()?).is_err() {
        return skip(SkipReason::InvalidName);
    }
    let file_type = child.file_type()?;
    if file_type.is_symlink() {
        return skip(SkipReason::Symlink);
    }
    let abs = child.path();
    if file_type.is_dir() {
        subdirs.push((abs.clone(), ConfidentialText::joined(rel.expose()?, "/")?));
        entries.push(rel.expose()?, &abs, true, 0)?;
    } else if file_type.is_file() {
        let size = super::source_metadata::Metadata::read(&abs)?.bytes();
        entries.push(rel.expose()?, &abs, false, size)?;
    } else {
        return skip(SkipReason::Special);
    }
    Ok(())
}
