//! Sandbox (SPEC section 5b): after start the process restricts itself irreversibly. **Landlock** limits
//! file access (and TCP), **seccomp-BPF** limits system calls. Both apply to all threads created
//! *afterwards*; hence [`apply`] must run before further threads (e.g. rayon) are started.
//!
//! - Landlock unavailable or partial: abort before private processing.
//! - Seccomp on an unsupported architecture: abort.
//! - Seccomp failure on a supported architecture: abort ([`Error::Sandbox`]).

mod landlock;
mod seccomp;
mod syscalls;

use crate::Error;
use std::path::PathBuf;

use crate::Result;

/// DE: Einsatzprofil. EN: Usage profile.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Profile {
    /// DE: Ein CLI-Befehl: nur die genannten Pfade, Terminal, kein Netzwerk.
    /// EN: One CLI command: only the named paths, terminal, no network.
    Cli(CliAccess),
}

/// DE: Freigegebene Pfade eines CLI-Befehls. Alle Pfade müssen existieren.
/// EN: Permitted paths of a CLI command. All paths must exist.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliAccess {
    /// DE: Nur lesen (Datei oder Ordner rekursiv). EN: Read only (file or directory recursively).
    pub read: Vec<PathBuf>,
    /// DE: Zielordner: anlegen, schreiben, umbenennen, entfernen (rekursiv).
    /// EN: Target directories: create, write, rename, remove (recursively).
    pub write_dirs: Vec<PathBuf>,
}

/// DE: Zustand einer Schutzschicht. EN: State of one protection layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// DE: Vollständig aktiv. EN: Fully active.
    Full,
    /// DE: Teilweise aktiv (älterer Kernel). EN: Partially active (older kernel).
    Partial,
    /// DE: Vom System nicht unterstützt. EN: Not supported by the system.
    Unsupported,
    /// DE: Vom Nutzer abgeschaltet (`--no-sandbox`). EN: Disabled by the user (`--no-sandbox`).
    Disabled,
}

impl Status {
    /// DE: Kurzname für Ausgaben. EN: Short name for output.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
            Self::Unsupported => "unsupported",
            Self::Disabled => "disabled",
        }
    }
}

/// DE: Ergebnis von [`apply`]. EN: Result of [`apply`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxReport {
    /// DE: Landlock (Dateien, TCP). EN: Landlock (files, TCP).
    pub landlock: Status,
    /// DE: Seccomp (Systemaufrufe). EN: Seccomp (system calls).
    pub seccomp: Status,
}

impl SandboxReport {
    /// DE: Bericht für `--no-sandbox`. EN: Report for `--no-sandbox`.
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            landlock: Status::Disabled,
            seccomp: Status::Disabled,
        }
    }

    /// DE: `true`, wenn beide Schichten vollständig aktiv sind.
    /// EN: `true` if both layers are fully active.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.landlock == Status::Full && self.seccomp == Status::Full
    }
}

/// DE: Aktiviert die Sandbox für `profile` (unumkehrbar, wirkt auf den aufrufenden
/// Thread und alle danach erzeugten).
/// EN: Enables the sandbox for `profile` (irreversible, applies to the calling thread
/// and all threads created afterwards).
///
/// # Errors
/// DE/EN: [`Error::Sandbox`], wenn nicht beide Schichten vollständig aktiv sind /
/// if both layers cannot be fully enforced.
pub fn apply(profile: &Profile) -> Result<SandboxReport> {
    // DE: Gruppen sind danach nicht mehr lesbar (#338). EN: Groups are unreadable afterwards (#338).
    crate::fs_policy::prime();
    apply_with(profile, landlock::restrict, |_| seccomp::install())
}

fn apply_with(
    profile: &Profile,
    restrict: impl FnOnce(&Profile) -> std::result::Result<Status, ()>,
    install: impl FnOnce(&Profile) -> std::result::Result<Status, ()>,
) -> Result<SandboxReport> {
    let landlock = restrict(profile).map_err(|()| Error::Sandbox)?;
    if landlock != Status::Full {
        return Err(Error::Sandbox);
    }
    let seccomp = install(profile).map_err(|()| Error::Sandbox)?;
    if seccomp != Status::Full {
        return Err(Error::Sandbox);
    }
    Ok(SandboxReport { landlock, seccomp })
}

#[cfg(test)]
#[path = "sandbox_tests.rs"]
mod tests;
