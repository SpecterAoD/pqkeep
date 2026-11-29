//! DE: Berichtsrecord vor privaten Zählern/Präsenzflags sperren; Ausgabe bewusst ausleihen.
//! EN: Prelock report records before private counts/presence flags; disclose explicitly.
use super::{SignedBy, SkippedEntries};
use crate::{Error, Result, crypto::secret_state::SecretState};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Default)]
struct State {
    files: u64,
    directories: u64,
    bytes: u64,
    next_files: u64,
    next_bytes: u64,
    skipped: SkippedEntries,
    signer: Option<SignedBy>,
}
impl Zeroize for State {
    fn zeroize(&mut self) {
        self.files.zeroize();
        self.directories.zeroize();
        self.bytes.zeroize();
        self.next_files.zeroize();
        self.next_bytes.zeroize();
        self.skipped = SkippedEntries::default();
        self.signer = None;
    }
}
impl Drop for State {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for State {}

/// DE: Geschützter Vorgangsbericht; nur ausdrückliche Getter geben Metadaten frei.
/// EN: Protected operation report; only explicit getters disclose metadata.
pub struct Report(SecretState<State>);

impl Report {
    /// DE: Leeren vollständigen Record vor privaten Daten sperren, niemals Plaintext-Fallback.
    /// EN: Lock the complete empty record before private data, never fall back to plaintext.
    ///
    /// # Errors
    /// DE/EN: [`Error::MemoryLock`] bei verweigerter Sperre / when locking is denied.
    pub fn empty() -> Result<Self> {
        Ok(Self(SecretState::new(State::default())?))
    }

    /// DE: Caller-Zähler erst nach erfolgreicher Sperre übernehmen; keine Authentisierungszusage.
    /// EN: Copy caller counts only after locking succeeds; this is no authentication proof.
    ///
    /// # Errors
    /// DE/EN: wie / as [`Self::empty`].
    pub fn with_counts(files: u64, directories: u64, bytes: u64) -> Result<Self> {
        let mut out = Self::empty()?;
        let state = out.0.get_mut();
        state.files = files;
        state.directories = directories;
        state.bytes = bytes;
        Ok(out)
    }

    /// DE: Dateizahl bewusst offenlegen. EN: Explicitly disclose file count.
    #[must_use]
    pub fn files(&self) -> u64 {
        self.0.get().files
    }

    /// DE: Ordnerzahl bewusst offenlegen. EN: Explicitly disclose directory count.
    #[must_use]
    pub fn directories(&self) -> u64 {
        self.0.get().directories
    }

    /// DE: Nutzdatenumfang bewusst offenlegen. EN: Explicitly disclose payload byte count.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.0.get().bytes
    }

    /// DE: Gesperrte Skip-Sammlung ausleihen. EN: Borrow the protected skipped collection.
    #[must_use]
    pub fn skipped(&self) -> &SkippedEntries {
        &self.0.get().skipped
    }

    /// DE: Geprüften Absender bewusst ausleihen. EN: Explicitly borrow the verified sender.
    #[must_use]
    pub fn signer(&self) -> Option<&SignedBy> {
        self.0.get().signer.as_ref()
    }

    pub(super) fn set_skipped(&mut self, skipped: SkippedEntries) {
        self.0.get_mut().skipped = skipped;
    }
    pub(super) fn clear(&mut self) {
        self.0.get_mut().zeroize();
    }
    pub(super) fn set_signer(&mut self, signer: SignedBy) {
        self.0.get_mut().signer = Some(signer);
    }
    pub(super) fn add_file(&mut self, bytes: u64) -> Result<()> {
        let state = self.0.get_mut();
        // DE: Beide Ergebnisse geschützt prüfen, bevor der bisherige Bericht geändert wird.
        // EN: Check both results in protected storage before changing the original report.
        state.next_files = state.files.checked_add(1).ok_or_else(overflow)?;
        state.next_bytes = state.bytes.checked_add(bytes).ok_or_else(overflow)?;
        state.files = state.next_files;
        state.bytes = state.next_bytes;
        state.next_files.zeroize();
        state.next_bytes.zeroize();
        Ok(())
    }
    pub(super) fn add_directory(&mut self) -> Result<()> {
        let state = self.0.get_mut();
        state.directories = state.directories.checked_add(1).ok_or_else(overflow)?;
        Ok(())
    }
    pub(super) fn add_bytes(&mut self, bytes: u64) -> Result<()> {
        let state = self.0.get_mut();
        state.bytes = state.bytes.checked_add(bytes).ok_or_else(overflow)?;
        Ok(())
    }
}

fn overflow() -> Error {
    Error::InvalidInput { field: "archive" }
}

impl PartialEq for Report {
    fn eq(&self, other: &Self) -> bool {
        let (left, right) = (self.0.get(), other.0.get());
        left.files == right.files
            && left.directories == right.directories
            && left.bytes == right.bytes
            && left.skipped == right.skipped
            && left.signer == right.signer
    }
}
impl Eq for Report {}
impl std::fmt::Debug for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Report([REDACTED])")
    }
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;
