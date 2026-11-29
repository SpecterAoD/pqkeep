//! DE: Authentisierte, begrenzte Metadatenliste ohne Extraktion (#117).
//! EN: Authenticated, bounded metadata listing without extraction (#117).

use std::path::Path;

use super::archive::Entry;
use super::{ConfidentialEntries, ConfidentialText, Report, Unlock, scan};
use crate::crypto::secret_state::SecretState;
use crate::{Error, Result};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// DE: List-Grenze; check/decrypt behalten ihre Grenzen. EN: Listing-only entry cap.
pub const MAX_LIST_ENTRIES: usize = 10_000;
/// DE: Summe der UTF-8-Pfadbytes, ohne Dateninhalt. EN: Aggregate UTF-8 path bytes, not payload.
pub const MAX_LIST_PATH_BYTES: usize = 16 * 1024 * 1024;

/// DE: Archivtyp, niemals Symlinks oder aktive Inhalte. EN: Entry kind, never symlinks/active content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// DE: Datei. EN: File.
    File,
    /// DE: Ordner. EN: Directory.
    Directory,
}

/// DE: Geprüfte Metadaten; nur nach ausdrücklicher Anforderung anzeigen.
/// EN: Verified metadata; display only when explicitly requested.
#[derive(PartialEq, Eq)]
pub struct ListEntry {
    /// DE: Relativer UTF-8-Archivpfad. EN: Relative UTF-8 archive path.
    pub path: ConfidentialText,
    /// DE: Datei oder Ordner. EN: File or directory.
    pub kind: EntryKind,
    /// DE: Dateigröße; bei Ordnern None. EN: File size; None for directories.
    pub bytes: Option<u64>,
}

/// DE: Vollständig geprüfte Liste in Archivreihenfolge, keine Absenderidentität.
/// EN: Fully checked listing in archive order, not proof of sender identity.
pub struct Listing(SecretState<State>);

struct State {
    entries: ConfidentialEntries,
    report: Report,
    path_bytes: usize,
    next_path_bytes: usize,
}

impl Listing {
    /// DE: Vollständigen leeren Sammelzustand vor privaten Daten sperren.
    /// EN: Lock the complete empty collection state before private data.
    ///
    /// # Errors
    /// DE/EN: [`Error::MemoryLock`] bei verweigerter Sperre / when locking is denied.
    pub fn empty() -> Result<Self> {
        Ok(Self(SecretState::new(State {
            entries: ConfidentialEntries::default(),
            report: Report::empty()?,
            path_bytes: 0,
            next_path_bytes: 0,
        })?))
    }

    /// DE: Caller-Owner erst nach Sperre übernehmen; Quellschutz bleibt Caller-Vertrag.
    /// EN: Transfer caller owners only after locking; source protection is the caller's contract.
    ///
    /// # Errors
    /// DE/EN: wie / as [`Self::empty`]; keine zusätzliche Authentisierungszusage / no authentication claim.
    pub fn from_parts(entries: ConfidentialEntries, report: Report) -> Result<Self> {
        let mut out = Self::empty()?;
        out.0.get_mut().entries = entries;
        out.0.get_mut().report = report;
        Ok(out)
    }

    /// DE: Validierte Einträge bewusst ausleihen. EN: Explicitly borrow validated entries.
    #[must_use]
    pub fn entries(&self) -> &ConfidentialEntries {
        &self.0.get().entries
    }

    /// DE: Geschützten Bericht bewusst ausleihen. EN: Explicitly borrow the protected report.
    #[must_use]
    pub fn report(&self) -> &Report {
        &self.0.get().report
    }
}

impl Zeroize for State {
    fn zeroize(&mut self) {
        self.entries = ConfidentialEntries::default();
        self.report.clear();
        self.path_bytes.zeroize();
        self.next_path_bytes.zeroize();
    }
}
impl Drop for State {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for State {}

fn limit() -> Error {
    Error::InvalidInput {
        field: "list_limit",
    }
}

impl State {
    fn push(&mut self, entry: &Entry) -> Result<()> {
        let path = entry.path()?;
        self.next_path_bytes = self
            .path_bytes
            .checked_add(path.bytes().len())
            .ok_or_else(limit)?;
        if self.entries.len() >= MAX_LIST_ENTRIES || self.next_path_bytes > MAX_LIST_PATH_BYTES {
            return Err(limit());
        }
        self.entries.prepare()?;
        self.entries.push(entry)?;
        self.path_bytes = self.next_path_bytes;
        self.next_path_bytes.zeroize();
        Ok(())
    }
}

/// DE: Prüft eine v1/v2-Quelle vollständig und liefert erst dann ihre Metadaten.
/// Kein Dateischreiben, kein Temp-Spool, keine vorläufigen Ergebnisse. Nutzdaten werden
/// gestreamt verworfen; Metadaten/Prüfstrukturen wachsen innerhalb der List-Grenzen.
/// EN: Fully verifies one v1/v2 source before returning metadata. No file writes,
/// temporary spool or provisional output. Payload is streamed/discarded; metadata and
/// validation structures grow within listing caps. No constant-total-memory guarantee.
///
/// # Errors
/// DE/EN: wie / as [`super::check`], zusätzlich / additionally
/// [`Error::InvalidInput`] mit / with field `list_limit` bei / for listing limits.
pub fn list(source: &Path, unlock: &Unlock<'_>) -> Result<Listing> {
    let mut out = Listing::empty()?;
    let state = out.0.get_mut();
    state.report = scan::read(source, unlock, None, |entry| state.push(entry))?;
    Ok(out)
}

impl PartialEq for Listing {
    fn eq(&self, other: &Self) -> bool {
        self.entries() == other.entries() && self.report() == other.report()
    }
}
impl Eq for Listing {}

#[cfg(test)]
#[path = "list_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "list_owner_tests.rs"]
mod owner_tests;

impl std::fmt::Debug for ListEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ListEntry([REDACTED])")
    }
}
impl std::fmt::Debug for Listing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Listing([REDACTED])")
    }
}

impl Zeroize for ListEntry {
    fn zeroize(&mut self) {
        self.path.zeroize();
        self.bytes.zeroize();
        self.kind = EntryKind::Directory;
    }
}

impl Drop for ListEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}
