//! DE: Schutz der Temporärausgabe gegen Austausch (#338): Dateien behalten ein zweites Handle
//! (Veröffentlichen und Prüfen über den Deskriptor); Ordner werden ohne Symlink-Folgen geöffnet,
//! Eigentümer und Rechte (0700) geprüft und unter Linux über `/proc/self/fd/N` beschrieben – ein
//! umbenannter oder ersetzter Temporärname lenkt keine Schreibvorgänge mehr um.
//! EN: Protection of the temporary output against replacement (#338): files keep a second handle
//! (publish and verify via the descriptor); directories are opened without following symlinks,
//! owner and mode (0700) are checked and on Linux they are written via `/proc/self/fd/N` – a
//! renamed or replaced temporary name no longer redirects writes.

use std::fs::File;
use std::path::{Path, PathBuf};

use crate::Result;
#[cfg(not(windows))]
use crate::fs_identity::rename_noreplace;
use crate::fs_identity::{Identity, clear_dir, is_own, verify};
#[cfg(windows)]
use crate::fs_identity::{rename_handle, replaced};
use crate::fsutil::{OutputFile, handle_of, open_new, open_new_secret, open_unnamed};

/// DE: Temporärdatei: unter Linux namenlos, sonst benannt (#338); benannt unter Linux nur in nicht
/// fremd beschreibbaren Ordnern, weil Veröffentlichen und Aufräumen dann über den Namen laufen.
/// EN: Unnamed on Linux, else named (#338); named on Linux only in directories that are not
/// foreign-writable, because publishing and cleanup then work by name.
pub(super) fn new_file(temp: &Path, secret: bool) -> Result<OutputFile> {
    if let Some(file) = open_unnamed(temp)? {
        return Ok(file);
    }
    #[cfg(target_os = "linux")]
    crate::fs_policy::ensure_unshared_parent(temp)?;
    Ok(if secret {
        open_new_secret(temp)?
    } else {
        open_new(temp)?
    })
}

/// DE: Offenes eigenes Objekt. EN: Open own object.
pub(super) struct Guard {
    pub handle: File,
    pub id: Identity,
    /// DE: Pfad über das Handle (Linux, Ordner). EN: Path via the handle (Linux, directories).
    pub via: Option<PathBuf>,
}

impl Guard {
    /// DE: Für eine Temporärdatei. EN: For a temporary file.
    pub(super) fn file(file: &OutputFile) -> Result<Self> {
        let handle = handle_of(file)?;
        let id = Identity::of(&handle)?;
        Ok(Self {
            handle,
            id,
            via: None,
        })
    }

    /// DE: Für einen gerade angelegten Temporärordner (Linux). EN: For a just created temp dir.
    #[cfg(target_os = "linux")]
    pub(super) fn dir(temp: &Path) -> Result<Option<Self>> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let handle = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(temp)?;
        let meta = handle.metadata()?;
        // DE: Nur der eigene neue Ordner; offene FAT-Rechte erfordern die ausdrückliche Freigabe.
        // EN: Only our own new directory; open FAT permissions require explicit opt-in.
        #[cfg(test)]
        let mode = crate::fs_test_switches::masked(meta.mode(), true);
        #[cfg(not(test))]
        let mode = meta.mode();
        let private = mode.trailing_zeros() >= 6;
        let own = meta.uid() == rustix::process::geteuid().as_raw()
            && (private || crate::fs_policy::unprotected_allowed());
        if !own {
            return Err(crate::fs_identity::replaced().into());
        }
        let id = Identity::of(&handle)?;
        let via = crate::fs_identity::handle_path(&handle);
        // DE: Ein gerade angelegter Ordner ist leer; ein untergeschobener fremder Ordner mit Inhalt
        //     wird nie übernommen (und daher nie geleert) – #338.
        // EN: A just created directory is empty; a substituted foreign directory with content is
        //     never adopted (and therefore never emptied) – #338.
        if !is_empty(&handle)? {
            return Err(crate::fs_identity::replaced().into());
        }
        Ok(Some(Self { handle, id, via }))
    }

    /// DE: Windows: Ordner ohne Reparse-Folgen und ohne „Löschen teilen“ öffnen – solange das Handle
    /// offen ist, kann niemand ihn umbenennen oder ersetzen; Reparse-Punkte werden abgewiesen.
    /// EN: Windows: open the directory without following reparse points and without delete sharing –
    /// while the handle is open nobody can rename or replace it; reparse points are rejected.
    #[cfg(windows)]
    pub(super) fn dir(temp: &Path) -> Result<Option<Self>> {
        use crate::fs_identity::windows::{
            DELETE, NO_FOLLOW, READ_ATTRIBUTES, READ_CONTROL, SHARE_NO_DELETE,
        };
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        let handle = std::fs::OpenOptions::new()
            .access_mode(READ_ATTRIBUTES | READ_CONTROL | DELETE)
            .share_mode(SHARE_NO_DELETE)
            .custom_flags(NO_FOLLOW)
            .open(temp)?;
        let meta = handle.metadata()?;
        // DE/EN: FILE_ATTRIBUTE_REPARSE_POINT
        // DE: Und wirklich der eigene, geschützte Ordner (nicht dazwischen ersetzt). Ohne dauerhafte
        //     Zugriffslisten (FAT) gibt es weder Rechte noch Junctions – dort nur die übrigen
        //     Prüfungen (Codex-Fund #362).
        // EN: And really our own protected directory (not replaced in between). Without persistent
        //     access lists (FAT) there are neither rights nor junctions – only the other checks
        //     there (Codex finding #362).
        let reparse = meta.file_attributes() & 0x400 != 0;
        let acls = pqkeep_platform::persistent_acls(&handle)?;
        if !meta.is_dir() || reparse || (acls && !pqkeep_platform::is_private_own(&handle)?) {
            return Err(crate::fs_identity::replaced().into());
        }
        let id = Identity::of(&handle)?;
        Ok(Some(Self {
            handle,
            id,
            via: None,
        }))
    }

    /// DE: Andere Systeme: kein Ordner-Handle. EN: Other systems: no directory handle.
    #[cfg(not(any(target_os = "linux", windows)))]
    #[allow(clippy::unnecessary_wraps)] // DE/EN: gleiche Signatur wie unter Linux / same signature as on Linux
    pub(super) fn dir(_temp: &Path) -> Result<Option<Self>> {
        Ok(None)
    }
}

/// DE: Kindordner auf FAT über ein offenes Handle veröffentlichen: dessen ID kann beim Rename
/// wechseln. EN: Publish a child directory through its open handle; FAT may change its ID.
pub(super) fn publish_child_dir(source: &Path, target: &Path) -> Result<()> {
    let id = Identity::at(source)?;
    #[cfg(windows)]
    {
        let guard = Guard::dir(source)?.ok_or_else(replaced)?;
        if guard.id != id {
            return Err(replaced().into());
        }
        rename_handle(&guard.handle, source, target, false)?;
        verify(target, Identity::of(&guard.handle)?)?;
    }
    #[cfg(not(windows))]
    {
        rename_noreplace(source, target)?;
        verify(target, id)?;
    }
    Ok(())
}

/// DE: Linux: ist der geöffnete Ordner leer? Gelesen über den Deskriptor (`openat(fd, ".")`), nicht
/// über den Namen – auch ohne `/proc` an das geöffnete Objekt gebunden (#338).
/// EN: Linux: is the opened directory empty? Read via the descriptor (`openat(fd, ".")`), not by
/// name – bound to the opened object even without `/proc` (#338).
#[cfg(target_os = "linux")]
pub(super) fn is_empty(handle: &File) -> std::io::Result<bool> {
    for entry in rustix::fs::Dir::read_from(handle)? {
        let name = entry?.file_name().to_bytes().to_vec();
        if name != b"." && name != b".." {
            return Ok(false);
        }
    }
    Ok(true)
}

/// DE: Neuer Temporärordner: Unix 0700, Windows mit geschützter Zugriffsliste (nur Eigentümer,
/// SYSTEM) – sonst könnte ein Angreifer mit Schreibrecht im Zielordner darin Junctions anlegen.
/// EN: New temporary directory: Unix 0700, Windows with a protected access list (owner, SYSTEM) –
/// otherwise an attacker with write access to the target directory could create junctions inside.
/// DE: Linux: Wirken 0700 nicht (FAT-`dmask`), wird der leere Ordner per `rmdir` entfernt und mit
/// `readable_by_others` abgelehnt – vor [`Guard::dir`], das ihn sonst als „ausgetauscht“ ablehnen
/// und liegen lassen würde (Review #440). EN: Linux: if 0700 does not apply (FAT `dmask`), the
/// empty directory is removed via `rmdir` and refused with `readable_by_others` – before
/// [`Guard::dir`], which would otherwise reject it as "replaced" and leave it (review #440).
pub(super) fn make_temp_dir(temp: &Path) -> Result<()> {
    #[cfg(windows)]
    return Ok(pqkeep_platform::create_private_dir(temp)?);
    #[cfg(not(windows))]
    {
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(temp)?;
        let private = crate::fs_policy::ensure_private(&std::fs::symlink_metadata(temp)?);
        if private.is_err() {
            // DE: Nur ein leerer Ordner; ein Symlink oder fremder Inhalt bleibt unberührt.
            // EN: Only an empty directory; a symlink or foreign content stays untouched.
            let _ = std::fs::remove_dir(temp);
        }
        private
    }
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
    if let Some(g) = guard.as_ref().filter(|g| is_own(target, g.id)) {
        // DE: Datei per Hardlink veröffentlicht: nur den eigenen Temporärnamen entfernen.
        // EN: File published via hard link: only remove our own temporary name.
        if !is_dir && is_own(temp, g.id) {
            let _ = crate::fs_identity::release_name(temp, &g.handle);
        }
        return;
    }
    // DE: Windows: eigene Datei über das Handle löschen. Ordner: Inhalt leeren, solange das Handle
    //     ohne „Löschen teilen“ offen ist (der Name zeigt dann sicher auf unseren Ordner), danach nur
    //     den leeren Ordner entfernen (#338).
    // EN: Windows: delete our own file via the handle. Directories: empty the content while the
    //     handle without delete sharing is open (the name then surely points to our directory),
    //     afterwards remove only the empty directory (#338).
    #[cfg(windows)]
    let guard = match guard {
        Some(g) if is_own(temp, g.id) => {
            if is_dir {
                clear_dir(temp);
            } else {
                let _ = pqkeep_platform::delete_on_close(&g.handle);
            }
            drop(g);
            if is_dir {
                let _ = std::fs::remove_dir(temp);
            }
            return;
        }
        other => other,
    };
    match (guard.as_ref(), is_dir) {
        // DE: Ordner nur über das eigene Handle leeren; über den Namen nur einen dann leeren Ordner
        //     entfernen – ein untergeschobener Ordner mit Inhalt bleibt unberührt (#338).
        // EN: Empty the directory only via our own handle; by name only remove a then empty
        //     directory – a substituted directory with content stays untouched (#338).
        (Some(g), true) => {
            match &g.via {
                Some(via) => clear_dir(via),
                None if is_own(temp, g.id) => clear_dir(temp),
                None => {}
            }
            if is_own(temp, g.id) {
                let _ = std::fs::remove_dir(temp);
            }
        }
        (Some(g), false) => {
            if is_own(temp, g.id) {
                let _ = crate::fs_identity::release_name(temp, &g.handle);
            } else {
                let _ = g.handle.set_len(0);
            }
        }
        (None, true) => {
            let _ = std::fs::remove_dir_all(temp);
        }
        (None, false) => {
            let _ = std::fs::remove_file(temp);
        }
    }
    // DE: Handle erst jetzt schließen. EN: Close the handle only now.
    drop(guard);
}
