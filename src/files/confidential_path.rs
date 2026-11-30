//! DE: Native Pfade: vor privater Kopie Owner und Allokation sperren.
//! EN: Native paths: lock owner and allocation before private copying.

use std::{fmt, path::Path};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::hardening::memlock::{self, LockedRange};
use crate::{Error, Result, crypto::secret_state::SecretState};
use pqkeep_platform::EncodedPath;

const MAX_ENCODED: usize = 1024 * 1024;

#[path = "confidential_path_join.rs"]
mod join;
#[path = "confidential_path_parts.rs"]
mod parts;
#[path = "confidential_path_temp.rs"]
mod temp;

struct State {
    path: EncodedPath,
    lock: Option<LockedRange>,
}

impl State {
    fn prepare(&mut self, capacity: usize) -> Result<()> {
        if capacity > MAX_ENCODED {
            return Err(Error::InvalidInput { field: "path" });
        }
        self.path.prepare(capacity).map_err(|_| Error::MemoryLock)?;
        let (addr, bytes) = self.path.allocation_range();
        let lock = memlock::lock_range(addr, bytes);
        if !lock.complete(addr, bytes) {
            return Err(Error::MemoryLock);
        }
        self.lock = Some(lock);
        Ok(())
    }
}

impl Zeroize for State {
    fn zeroize(&mut self) {
        self.path.zeroize();
        // DE: Puffer erst nach vollstaendigem Wipe entsperren, danach freigeben.
        // EN: Unlock only after complete wiping, then free the buffer.
        self.lock.take();
    }
}
impl Drop for State {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for State {}

/// DE: Vertraulicher nativer Pfad, kein Clone/Display/Serialize; Debug redigiert.
/// EN: Confidential native path, no Clone/Display/Serialize; redacted Debug.
pub struct ConfidentialPath(SecretState<State>);

impl Zeroize for ConfidentialPath {
    fn zeroize(&mut self) {
        self.0.get_mut().zeroize();
    }
}

impl ConfidentialPath {
    fn empty() -> Result<Self> {
        Ok(Self(SecretState::new(State {
            path: EncodedPath::empty(),
            lock: None,
        })?))
    }

    /// DE: Quelle bleibt Caller-Verantwortung; internes Ziel vor der Kopie sperren.
    /// EN: Caller owns source policy; lock the internal destination before copying.
    /// # Errors
    /// DE/EN: [`Error::MemoryLock`] oder uebergrosser Pfad / or oversized path.
    pub fn from_path(source: &Path) -> Result<Self> {
        let mut out = Self::empty()?;
        out.0
            .get_mut()
            .prepare(source.as_os_str().as_encoded_bytes().len())?;
        out.0.get_mut().path.append_os(source.as_os_str())?;
        Ok(out)
    }

    /// DE: Nur fuer angeforderte Dateisystem-/Ausgabeschnittstellen ausleihen.
    /// EN: Borrow only for requested filesystem/disclosure interfaces.
    #[must_use]
    pub fn expose(&self) -> &Path {
        self.0.get().path.as_path()
    }

    /// DE: Explizite Kopie nur nach erfolgreicher Zielsperre.
    /// EN: Explicit duplication only after successful destination locking.
    /// # Errors
    /// DE/EN: [`Error::MemoryLock`].
    pub fn try_duplicate(&self) -> Result<Self> {
        Self::from_path(self.expose())
    }

    /// DE: Gepruefte relative Archivkomponente ohne gewoehnlichen Pfadpuffer anfuegen.
    /// EN: Append a validated relative archive component without ordinary path staging.
    /// # Errors
    /// DE/EN: [`Error::MemoryLock`] oder ungueltige/uebergrosse Komponente / invalid/oversized component.
    pub fn join_component(&self, component: &str) -> Result<Self> {
        join::component(self, std::ffi::OsStr::new(component))
    }

    pub(crate) fn join_os_component(&self, component: &std::ffi::OsStr) -> Result<Self> {
        join::component(self, component)
    }

    /// DE: Elternpfad ohne gewoehnlichen Pfadpuffer kopieren.
    /// EN: Copy the parent without ordinary path staging.
    /// # Errors
    /// DE/EN: [`Error::MemoryLock`].
    pub fn parent(&self) -> Result<Option<Self>> {
        parts::parent(self.expose())
    }

    /// DE: Nativen Dateinamen ohne Unicode-Verlust geschuetzt kopieren.
    /// EN: Copy the native file name into protected storage without Unicode loss.
    /// # Errors
    /// DE/EN: [`Error::MemoryLock`].
    pub fn file_name(&self) -> Result<Option<Self>> {
        parts::file_name(self.expose())
    }

    pub(crate) fn from_parts(prefix: &str, name: &std::ffi::OsStr, suffix: &str) -> Result<Self> {
        let mut out = Self::empty()?;
        out.0.get_mut().prepare(
            prefix
                .len()
                .checked_add(name.as_encoded_bytes().len())
                .and_then(|len| len.checked_add(suffix.len()))
                .ok_or(Error::MemoryLock)?,
        )?;
        out.0.get_mut().path.append_text(prefix)?;
        out.0.get_mut().path.append_os(name)?;
        out.0.get_mut().path.append_text(suffix)?;
        Ok(out)
    }
}

impl ConfidentialPath {
    pub(crate) fn temporary(source: &Path, tag: Option<&super::ConfidentialText>) -> Result<Self> {
        temp::path(source, tag)
    }
}

impl fmt::Debug for ConfidentialPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConfidentialPath([REDACTED])")
    }
}

#[cfg(test)]
#[path = "confidential_path_tests.rs"]
mod tests;
