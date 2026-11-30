//! DE: Schutz der Temporärausgabe gegen Austausch (#338): Dateien behalten ein zweites Handle
//! (Veröffentlichen und Prüfen über den Deskriptor); Ordner werden ohne Symlink-Folgen geöffnet,
//! Eigentümer und Rechte (0700) geprüft und unter Linux über `/proc/self/fd/N` beschrieben – ein
//! umbenannter oder ersetzter Temporärname lenkt keine Schreibvorgänge mehr um.
//! EN: Protection of the temporary output against replacement (#338): files keep a second handle
//! (publish and verify via the descriptor); directories are opened without following symlinks,
//! owner and mode (0700) are checked and on Linux they are written via `/proc/self/fd/N` – a
//! renamed or replaced temporary name no longer redirects writes.

use super::ConfidentialPath;
use std::fs::File;
use std::path::Path;

use crate::Result;
use crate::fs_identity::{Identity, clear_dir, is_own};
use crate::fsutil::{OutputFile, handle_of};

/// DE: Offenes eigenes Objekt. EN: Open own object.
pub(super) struct Guard {
    pub handle: File,
    pub id: Identity,
    /// DE: Pfad über das Handle (Linux, Ordner). EN: Path via the handle (Linux, directories).
    pub via: Option<ConfidentialPath>,
}

impl Guard {
    /// DE: Für eine Temporärdatei. EN: For a temporary file.
    pub(super) fn file(file: &OutputFile, mut id: Identity) -> Result<Self> {
        let handle = handle_of(file)?;
        id.capture_file(&handle)?;
        Ok(Self {
            handle,
            id,
            via: None,
        })
    }

    /// DE: Für einen gerade angelegten Temporärordner (Linux). EN: For a just created temp dir.
    #[cfg(target_os = "linux")]
    pub(super) fn dir(temp: &Path, mut id: Identity) -> Result<Option<Self>> {
        let handle = super::output_open::directory(temp)?;
        id.capture_file(&handle)?;
        let own = id.is_private_directory();
        if !own {
            return Err(crate::fs_identity::replaced().into());
        }
        let via = crate::fs_identity::handle_path(&handle)?;
        Ok(Some(Self { handle, id, via }))
    }

    /// DE: Windows: Ordner ohne Reparse-Folgen und ohne „Löschen teilen“ öffnen – solange das Handle
    /// offen ist, kann niemand ihn umbenennen oder ersetzen; Reparse-Punkte werden abgewiesen.
    /// EN: Windows: open the directory without following reparse points and without delete sharing –
    /// while the handle is open nobody can rename or replace it; reparse points are rejected.
    #[cfg(windows)]
    pub(super) fn dir(temp: &Path, mut id: Identity) -> Result<Option<Self>> {
        let handle = super::output_open::directory(temp)?;
        id.capture_file(&handle)?;
        // DE/EN: FILE_ATTRIBUTE_REPARSE_POINT
        // DE: Und wirklich der eigene, geschützte Ordner (nicht dazwischen ersetzt). Ohne dauerhafte
        //     Zugriffslisten (FAT) gibt es weder Rechte noch Junctions – dort nur die übrigen
        //     Prüfungen (Codex-Fund #362).
        // EN: And really our own protected directory (not replaced in between). Without persistent
        //     access lists (FAT) there are neither rights nor junctions – only the other checks
        //     there (Codex finding #362).
        let acls = pqkeep_platform::persistent_acls(&handle)?;
        if !id.is_directory_without_reparse()
            || (acls && !pqkeep_platform::is_private_own(&handle)?)
        {
            return Err(crate::fs_identity::replaced().into());
        }
        Ok(Some(Self {
            handle,
            id,
            via: None,
        }))
    }

    /// DE: Andere Systeme: kein Ordner-Handle. EN: Other systems: no directory handle.
    #[cfg(not(any(target_os = "linux", windows)))]
    #[allow(clippy::unnecessary_wraps)] // DE/EN: gleiche Signatur wie unter Linux / same signature as on Linux
    pub(super) fn dir(_temp: &Path, _id: Identity) -> Result<Option<Self>> {
        Ok(None)
    }
}

/// DE: Neuer Temporärordner: Unix 0700, Windows mit geschützter Zugriffsliste (nur Eigentümer,
/// SYSTEM) – sonst könnte ein Angreifer mit Schreibrecht im Zielordner darin Junctions anlegen.
/// EN: New temporary directory: Unix 0700, Windows with a protected access list (owner, SYSTEM) –
/// otherwise an attacker with write access to the target directory could create junctions inside.
pub(super) fn make_temp_dir(temp: &Path) -> Result<()> {
    super::native_path::NativePath::from_io_path(temp)?.create_directory(true)
}

/// DE: Aufräumen nach Fehler: nur das eigene Objekt. Liegt es weder unter dem Temporär- noch unter
/// dem Zielnamen, wurde der Name ausgetauscht: dann wird der Inhalt über das Handle geleert, der
/// fremde Name bleibt unberührt. Liegt es schon unter dem Zielnamen (Fehler nach dem
/// Veröffentlichen), bleibt alles, wie es ist.
/// EN: Cleanup after failure: only our own object. If it is neither under the temporary nor under
/// the target name, the name was swapped: the content is emptied via the handle and the foreign
/// name stays untouched. If it is already under the target name (failure after publishing),
/// everything stays as it is.
pub(super) fn cleanup(temp: &Path, target: &Path, is_dir: bool, guard: Option<Guard>) {
    if let Some(g) = guard.as_ref() {
        let Ok(target_own) = is_own(target, &g.id) else {
            return;
        };
        let Ok(temp_own) = is_own(temp, &g.id) else {
            return;
        };
        if target_own {
            if !is_dir && temp_own {
                let _ = crate::fs_identity::release_name(temp, &g.handle);
            }
            return;
        }
        #[cfg(windows)]
        if temp_own {
            if !is_dir {
                let _ = pqkeep_platform::delete_on_close(&g.handle);
            }
            drop(guard);
            if is_dir {
                let _ = std::fs::remove_dir_all(temp);
            }
            return;
        }
        if !temp_own {
            if is_dir {
                if let Some(via) = &g.via {
                    clear_dir(via.expose());
                }
            } else {
                let _ = g.handle.set_len(0);
            }
            return;
        }
    }
    if is_dir {
        let _ = std::fs::remove_dir_all(temp);
    } else {
        let _ = std::fs::remove_file(temp);
    }
    drop(guard);
}
