//! DE: Native Pfade: Owner und volle Allokation vor privater Kopie sperren.
//! EN: Native paths: lock owner and entire allocation before private copying.

use std::{fmt, path::Path};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::secret_state::SecretState;
use crate::hardening::memlock::LockedRange;
use crate::{Error, Result};
use pqkeep_platform::EncodedPath;

const MAX_ENCODED: usize = 1024 * 1024;

struct State {
    path: EncodedPath,
    lock: LockedRange,
}

impl State {
    fn prepare(&mut self, capacity: usize) -> Result<()> {
        self.path.prepare(capacity).map_err(|_| Error::MemoryLock)?;
        let (addr, bytes) = self.path.allocation_range();
        // DE: Auch den Sperrrecord im bereits gesperrten Owner befuellen.
        // EN: Populate the lock record inside the already locked owner as well.
        if !self.lock.acquire(addr, bytes) || !self.lock.complete(addr, bytes) {
            return Err(Error::MemoryLock);
        }
        Ok(())
    }
}

impl Zeroize for State {
    fn zeroize(&mut self) {
        self.path.zeroize();
        // DE: Erst den gesamten Puffer wipen, danach seine Seiten entsperren.
        // EN: Wipe the entire buffer before unlocking its pages.
        self.lock.zeroize();
    }
}
impl Drop for State {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for State {}

/// DE: Vertraulicher nativer Pfad ohne Clone/Display/Serialize; Debug redigiert.
/// EN: Confidential native path without Clone/Display/Serialize; redacted Debug.
pub struct ConfidentialPath(SecretState<State>);

impl ConfidentialPath {
    fn empty() -> Result<Self> {
        Ok(Self(SecretState::new(State {
            path: EncodedPath::empty(),
            lock: LockedRange::empty(),
        })?))
    }

    /// DE: Ziel vor der Kopie sperren; Quell-Ownership bleibt beim Caller.
    /// EN: Lock the destination before copying; the caller retains source ownership.
    /// # Errors
    /// DE/EN: [`Error::MemoryLock`] oder uebergrosser Pfad / or oversized path.
    pub fn from_path(source: &Path) -> Result<Self> {
        if source.as_os_str().as_encoded_bytes().len() > MAX_ENCODED {
            return Err(Error::InvalidInput { field: "path" });
        }
        let mut out = Self::empty()?;
        out.0
            .get_mut()
            .prepare(source.as_os_str().as_encoded_bytes().len())?;
        out.0.get_mut().path.append_os(source.as_os_str())?;
        Ok(out)
    }

    /// DE: Nur fuer bewusst angeforderte Dateisystem-/Ausgabeschnittstellen ausleihen.
    /// EN: Borrow only for explicitly requested filesystem/disclosure interfaces.
    #[must_use]
    pub fn expose(&self) -> &Path {
        self.0.get().path.as_path()
    }

    /// DE: Explizite Kopie erst nach erfolgreicher Zielsperre.
    /// EN: Explicit duplication only after successful destination locking.
    /// # Errors
    /// DE/EN: [`Error::MemoryLock`].
    pub fn try_duplicate(&self) -> Result<Self> {
        Self::from_path(self.expose())
    }
}

impl Zeroize for ConfidentialPath {
    fn zeroize(&mut self) {
        self.0.get_mut().zeroize();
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
