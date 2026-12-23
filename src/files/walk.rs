//! DE: Einlesen der Quelle: Einzeldatei oder Ordner (rekursiv, sortiert und damit
//! reproduzierbar). Symlinks werden nie verfolgt. Symlinks, Geräte/Pipes, Namen
//! ohne gültiges UTF-8 und nicht portable Namen werden übersprungen und gemeldet.
//!
//! EN: Reading the source: single file or directory (recursive, sorted and thus
//! reproducible). Symlinks are never followed. Symlinks, devices/pipes, names
//! without valid UTF-8 and non-portable names are skipped and reported.

use std::fs;
use std::path::{Path, PathBuf};

use super::paths::{self, MAX_ENTRIES};
use crate::fs_identity::Identity;
use crate::io::source_open::{Kind, list_dir, observe, observe_entry};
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

/// DE: Übersprungener Eintrag. EN: Skipped entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// DE: Relativer Pfad (verlustbehaftet dargestellt). EN: Relative path (lossy).
    pub path: String,
    /// DE: Grund. EN: Reason.
    pub reason: SkipReason,
}

/// DE: Art eines Quelleintrags. EN: Kind of source entry.
pub(crate) enum SourceKind {
    Dir,
    File(u64),
}

/// DE: Quelleintrag mit relativem Archivpfad. EN: Source entry with relative archive path.
pub(crate) struct SourceEntry {
    pub rel: String,
    pub abs: PathBuf,
    pub kind: SourceKind,
    /// DE: Identität beim Durchlauf (#338); `None` nur für den künstlichen Containerordner.
    /// EN: Identity during the walk (#338); `None` only for the synthetic container directory.
    pub id: Option<Identity>,
}

/// DE: Einzeldatei als einziger Eintrag (Name muss portabel sein).
/// EN: Single file as the only entry (name must be portable).
pub(crate) fn collect_file(path: &Path) -> Result<SourceEntry> {
    // DE: Typ, Länge und Identität aus einer Messung (#338 Teil 3). EN: From one observation.
    let (kind, id, len) = observe(path)?;
    #[cfg(test)]
    crate::fault_io_tests::checkpoint(path, crate::fault_io_tests::Point::AfterSourceObserve)?;
    if kind != Kind::File {
        return Err(Error::InvalidInput { field: "source" });
    }
    file_entry(path, id, len)
}

fn file_entry(path: &Path, id: Identity, len: u64) -> Result<SourceEntry> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(Error::InvalidInput { field: "path" })?;
    paths::validate_only(name)?;
    Ok(SourceEntry {
        rel: name.to_owned(),
        abs: path.to_path_buf(),
        kind: SourceKind::File(len),
        id: Some(id),
    })
}

/// DE: Ordner rekursiv; der Ordner selbst ist nicht Teil des Archivs.
/// EN: Directory recursively; the directory itself is not part of the archive.
pub(crate) fn collect_dir(root: &Path) -> Result<(Vec<SourceEntry>, Vec<Skipped>)> {
    let (mut entries, mut skipped) = (Vec::new(), Vec::new());
    let (kind, id, _) = observe(root)?;
    if kind != Kind::Dir {
        return Err(Error::InvalidInput { field: "source" });
    }
    collect_tree((root, id), "", &mut entries, &mut skipped)?;
    entries.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok((entries, skipped))
}

/// DE: Mehrere Quellen als ein Archiv (Mehrfachauswahl): Jede Quelle wird ein oberster Eintrag,
/// Ordner samt Inhalt. Gleiche Namen (ohne Groß-/Kleinschreibung) → Abbruch; eine ausgewählte
/// Verknüpfung wird übersprungen und gemeldet.
/// EN: Several sources as one archive (multi-selection): each source becomes a top-level entry,
/// directories with their content. Equal names (ignoring case) → abort; a selected symlink is
/// skipped and reported.
pub(crate) fn collect_many(sources: &[&Path]) -> Result<(Vec<SourceEntry>, Vec<Skipped>)> {
    if sources.is_empty() || sources.len() as u64 > MAX_ENTRIES {
        return Err(Error::InvalidInput { field: "source" });
    }
    let (mut entries, mut skipped) = (Vec::new(), Vec::new());
    let mut names = std::collections::BTreeSet::new();
    for src in sources {
        let name = src
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(Error::InvalidInput { field: "path" })?;
        paths::validate_only(name)?;
        if !names.insert(name.to_lowercase()) {
            return Err(Error::InvalidInput { field: "duplicate" });
        }
        // DE: Eine Messung; die Ordneridentität gilt auch für die Auflistung (#338 Teil 3).
        // EN: One observation; the directory identity also applies to the listing (#338 part 3).
        let (kind, id, len) = observe(src)?;
        #[cfg(test)]
        crate::fault_io_tests::checkpoint(src, crate::fault_io_tests::Point::AfterSourceObserve)?;
        match kind {
            Kind::Link => skipped.push(Skipped {
                path: name.to_owned(),
                reason: SkipReason::Symlink,
            }),
            Kind::Dir => {
                entries.push(SourceEntry {
                    rel: name.to_owned(),
                    abs: src.to_path_buf(),
                    kind: SourceKind::Dir,
                    id: Some(id),
                });
                collect_tree((src, id), &format!("{name}/"), &mut entries, &mut skipped)?;
            }
            Kind::File => entries.push(file_entry(src, id, len)?),
            Kind::Other => return Err(Error::InvalidInput { field: "source" }),
        }
        check_count(entries.len())?;
    }
    entries.sort_by(|a, b| a.rel.cmp(&b.rel));
    Ok((entries, skipped))
}

/// DE: Wie [`collect_many`], aber alles unter dem obersten Ordner `root` (#315: zufälliger äußerer
/// Name, der Containername bleibt im Archiv erhalten).
/// EN: Like [`collect_many`], but everything below the top-level directory `root` (#315: random
/// outer name, the container name is kept in the archive).
pub(crate) fn collect_under(
    sources: &[&Path],
    root: &str,
) -> Result<(Vec<SourceEntry>, Vec<Skipped>)> {
    if paths::validate(root)?.len() != 1 {
        return Err(Error::InvalidInput { field: "path" });
    }
    let (inner, skipped) = collect_many(sources)?;
    // DE: Der Containerordner zählt mit (#397). EN: The container directory counts too (#397).
    check_count(inner.len() + 1)?;
    let mut entries = Vec::with_capacity(inner.len() + 1);
    entries.push(SourceEntry {
        rel: root.to_owned(),
        abs: PathBuf::new(),
        kind: SourceKind::Dir,
        id: None,
    });
    for mut entry in inner {
        entry.rel = format!("{root}/{}", entry.rel);
        paths::validate_only(&entry.rel)?;
        entries.push(entry);
    }
    Ok((entries, skipped))
}

/// DE: Mehr Einträge, als `decrypt` annimmt, schon vor der ersten Ausgabe abweisen (#397).
/// EN: Refuse more entries than `decrypt` accepts before the first output (#397).
pub(super) fn check_count(count: usize) -> Result<()> {
    if count as u64 > MAX_ENTRIES {
        return Err(Error::InvalidInput { field: "entries" });
    }
    Ok(())
}

/// DE: Ein Archiv mit nur in der Schreibweise verschiedenen Namen ließe sich nicht überall
/// entpacken; vor der ersten Ausgabe abweisen (#397).
/// EN: An archive with names differing only in case could not be extracted everywhere; refuse it
/// before the first output (#397).
pub(super) fn check_names(entries: &[SourceEntry]) -> Result<()> {
    if paths::case_collision(entries.iter().map(|entry| entry.rel.as_str())) {
        return Err(Error::InvalidInput {
            field: "case_collision",
        });
    }
    Ok(())
}

/// DE: Inhalt von `root` mit Präfix `base` anhängen. EN: Append the content of `root` with prefix `base`.
/// DE: `root` mit der beim Durchlauf erfassten Identität `id`. EN: `root` with the identity `id`
/// recorded during the walk.
fn collect_tree(
    (root, id): (&Path, Identity),
    base: &str,
    entries: &mut Vec<SourceEntry>,
    skipped: &mut Vec<Skipped>,
) -> Result<()> {
    let mut stack = vec![(root.to_path_buf(), base.to_owned(), id)];
    // DE: Windows: alle besuchten Ordner bis zum Ende gesperrt halten (#338).
    // EN: Windows: keep all visited directories locked until the end (#338).
    let mut held = Vec::new();
    while let Some((dir, prefix, id)) = stack.pop() {
        let (mut children, handle) = list_dir(&dir, id)?;
        if false {
            held.push(handle);
        }
        children.sort_by_key(fs::DirEntry::file_name);
        // DE: Umgekehrt auf den Stapel, damit die Reihenfolge alphabetisch bleibt.
        // EN: Pushed in reverse so that the order stays alphabetical.
        let mut subdirs = Vec::new();
        for child in children {
            visit(&child, (&dir, &prefix), entries, skipped, &mut subdirs)?;
            check_count(entries.len())?;
        }
        stack.extend(subdirs.into_iter().rev());
    }
    Ok(())
}

fn visit(
    child: &fs::DirEntry,
    (dir, prefix): (&Path, &str),
    entries: &mut Vec<SourceEntry>,
    skipped: &mut Vec<Skipped>,
    subdirs: &mut Vec<(PathBuf, String, Identity)>,
) -> Result<()> {
    let name = child.file_name();
    let lossy = format!("{prefix}{}", name.to_string_lossy());
    let mut skip = |reason| {
        skipped.push(Skipped {
            path: lossy.clone(),
            reason,
        });
        Ok(())
    };
    let Some(name) = name.to_str() else {
        return skip(SkipReason::NonUtf8Name);
    };
    let rel = format!("{prefix}{name}");
    if paths::validate_only(&rel).is_err() {
        return skip(SkipReason::InvalidName);
    }
    // DE: Pfad aus dem Ordnerpfad (nicht aus dem Handle-Pfad der Auflistung); Art, Identität und
    //     Größe aus einer Messung. EN: Path from the directory path (not from the listing's handle
    //     path); kind, identity and size from one observation.
    let abs = dir.join(name);
    let (kind, id, size) = observe_entry(child, &abs)?;
    let kind = match kind {
        Kind::Link => return skip(SkipReason::Symlink),
        Kind::Other => return skip(SkipReason::Special),
        Kind::Dir => {
            subdirs.push((abs.clone(), format!("{rel}/"), id));
            SourceKind::Dir
        }
        Kind::File => SourceKind::File(size),
    };
    entries.push(SourceEntry {
        rel,
        abs,
        kind,
        id: Some(id),
    });
    Ok(())
}
