//! DE: Provenienz bewahren: nur lokale OsStr-Bytes und gueltiges UTF8 anfuegen.
//! EN: Preserve provenance: append only local `OsStr` bytes and valid UTF8.

use std::ffi::OsStr;
use std::io;
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// DE: Opaquer nativer Pfadspeicher ohne String-/OsString-Zwischenkopie.
/// Vor privaten Daten Record und volle Allokation im Caller stabil sperren.
/// EN: Opaque native path storage without String/OsString staging. The caller
/// must stably lock the record and entire allocation before private population.
/// Keine Eingabe roher Bytefolgen / no raw-byte input API.
pub struct EncodedPath {
    bytes: Vec<u8>,
    used: usize,
    end: usize,
}

impl EncodedPath {
    /// DE/EN: Nur oeffentliche Anfangswerte / public initial values only.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            bytes: Vec::new(),
            used: 0,
            end: 0,
        }
    }

    /// DE: Frischen leeren Speicher vorbereiten; vor append den ganzen Bereich sperren.
    /// EN: Prepare fresh empty storage; lock the entire range before append.
    /// # Errors
    /// DE/EN: Nicht frisch oder Allokation verweigert / not fresh or allocation refused.
    pub fn prepare(&mut self, capacity: usize) -> io::Result<()> {
        if self.bytes.capacity() != 0 || self.used != 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.bytes
            .try_reserve_exact(capacity)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        // DE: Auch eine moegliche Ueberallokation vor privater Befuellung initialisieren.
        // EN: Initialize any excess allocation before private population as well.
        self.bytes.resize(self.bytes.capacity(), 0);
        Ok(())
    }

    /// DE/EN: Vollstaendige stabile Allokation / entire stable allocation.
    #[must_use]
    pub fn allocation_range(&self) -> (usize, usize) {
        (self.bytes.as_ptr().addr(), self.bytes.capacity())
    }

    /// DE: Erst nach bestaetigter Sperre; nie private Reallokation oder roher Byte-Import.
    /// EN: Only after locking; never private reallocation or raw-byte import.
    /// # Errors
    /// DE/EN: Vorbereiteter Speicher reicht nicht / prepared storage insufficient.
    pub fn append_os(&mut self, source: &OsStr) -> io::Result<()> {
        // DE: Unter Windows duerfen getrennte Surrogathaelften nie verschmelzen.
        // EN: Never concatenate independently encoded surrogate halves on Windows.
        if self.used != 0 && !self.bytes[self.used - 1].is_ascii() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.append_bytes(source.as_encoded_bytes())
    }

    fn append_bytes(&mut self, source: &[u8]) -> io::Result<()> {
        self.end = self
            .used
            .checked_add(source.len())
            .filter(|end| *end <= self.bytes.len())
            .ok_or(io::ErrorKind::InvalidInput)?;
        self.bytes[self.used..self.end].copy_from_slice(source);
        self.used = self.end;
        self.end.zeroize();
        Ok(())
    }

    /// DE: UTF8 hat dieselbe lokale Encoding-Provenienz wie `OsStr::new`.
    /// EN: UTF8 has the same local encoding provenance as `OsStr::new`.
    /// # Errors
    /// DE/EN: Vorbereiteter Speicher reicht nicht / prepared storage insufficient.
    pub fn append_text(&mut self, source: &str) -> io::Result<()> {
        self.append_bytes(source.as_bytes())
    }

    /// DE: Nur bewusst ausleihen; Encoding-Invariante ist privat und bleibt erhalten.
    /// EN: Borrow explicitly; the private encoding invariant is preserved.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            Path::new(OsStr::from_bytes(&self.bytes[..self.used]))
        }
        #[cfg(not(unix))]
        {
            // SAFETY: No raw-byte ingress exists. The private buffer is populated
            // only with complete OsStr::as_encoded_bytes slices of this running
            // Rust version/target, or validated UTF8. An OsStr append requires an
            // empty destination or a preceding ASCII boundary, preventing adjacent
            // separately encoded surrogate halves. UTF8 cannot contain unpaired
            // surrogates. Every append preserves complete source boundaries;
            // used changes only after copy.
            // Zeroize resets used before wiping. The immutable borrow prevents
            // mutation/free while the derived OsStr/Path reference is live.
            Path::new(unsafe { OsStr::from_encoded_bytes_unchecked(&self.bytes[..self.used]) })
        }
    }
}

impl Zeroize for EncodedPath {
    fn zeroize(&mut self) {
        self.used.zeroize();
        self.end.zeroize();
        self.bytes.as_mut_slice().zeroize();
        self.bytes.spare_capacity_mut().zeroize();
    }
}
impl Drop for EncodedPath {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for EncodedPath {}

#[cfg(test)]
#[path = "encoded_path_tests.rs"]
mod tests;
