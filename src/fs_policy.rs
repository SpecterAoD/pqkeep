//! DE: Fremd beschreibbare Zielordner (#338). Benannte Zwischendateien und das Ersetzen eines Ziels
//! arbeiten unter Linux über Namen; in einem Ordner, in dem fremde Konten Einträge umbenennen oder
//! ersetzen können, wäre das angreifbar. Dort wird abgelehnt, bevor etwas angelegt wird. Namenlose
//! Ausgaben (`O_TMPFILE`) und Windows (Handles ohne „Löschen teilen“) sind nicht betroffen.
//! EN: Foreign-writable target directories (#338). Named staging files and replacing a target work
//! by name on Linux; in a directory where other accounts can rename or replace entries this would
//! be attackable. There the operation is refused before anything is created. Unnamed outputs
//! (`O_TMPFILE`) remain protected by their handle. Windows secret outputs require a private ACL.

use std::cell::Cell;
use std::path::Path;

use crate::Result;

thread_local! {
    static ALLOW_UNPROTECTED_TARGET: Cell<bool> = const { Cell::new(false) };
}

/// DE: Erlaubt nur im aktuellen Thread ausdrücklich Ausgaben ohne wirksame Dateirechte (#412).
/// Der Rückgabewert ist der vorherige Zustand und kann zum Wiederherstellen benutzt werden.
/// Jedes Konto am Rechner und jeder mit dem Datenträger kann die Ausgabe dann lesen.
/// EN: Explicitly permits outputs without effective file permissions on this thread only (#412).
/// The returned previous state can be restored by the caller. Every local account and anyone
/// holding the medium may then read the output.
#[must_use]
pub fn allow_unprotected_target(allow: bool) -> bool {
    ALLOW_UNPROTECTED_TARGET.with(|flag| flag.replace(allow))
}

pub(crate) fn unprotected_allowed() -> bool {
    ALLOW_UNPROTECTED_TARGET.with(Cell::get)
}

#[cfg(windows)]
pub(crate) fn map_private_file_error(error: std::io::Error) -> crate::Error {
    if matches!(error.get_ref(), Some(cause) if cause.is::<pqkeep_platform::UnprotectedTarget>()) {
        crate::Error::InvalidInput {
            field: "readable_by_others",
        }
    } else {
        error.into()
    }
}

fn require_protection(protected: bool) -> Result<()> {
    if protected || unprotected_allowed() {
        Ok(())
    } else {
        Err(crate::Error::InvalidInput {
            field: "readable_by_others",
        })
    }
}

#[cfg(windows)]
pub(crate) fn ensure_protected_volume(file: &std::fs::File) -> Result<()> {
    require_protection(pqkeep_platform::persistent_acls(file)?)
}

/// DE: Ermittelt Angaben, die nach dem Start der Sandbox nicht mehr verfügbar sind (Gruppen über
/// NSS; `getegid` verbietet der Seccomp-Filter).
/// EN: Determines facts that are unavailable once the sandbox runs (groups via NSS; the seccomp
/// filter forbids `getegid`).
#[cfg(target_os = "linux")]
pub(crate) fn prime() {
    let _ = me();
}

#[cfg(target_os = "linux")]
fn me() -> Me {
    static ME: std::sync::OnceLock<Me> = std::sync::OnceLock::new();
    *ME.get_or_init(|| Me {
        uid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getegid().as_raw(),
        // DE: Nicht ermittelbar → nicht privat (lehnt eher ab). EN: Unknown → not private (fail closed).
        group_private: pqkeep_platform::own_group_is_private().unwrap_or(false),
    })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// DE: Rechte und Besitz eines Ordners. EN: Permissions and ownership of a directory.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DirFacts {
    pub owner: u32,
    pub group: u32,
    pub mode: u32,
    /// DE: Erweiterte Zugriffs-ACL vorhanden (die Gruppenbits zeigen dann nur die Maske).
    /// EN: Extended access ACL present (the group bits then only show the mask).
    pub acl: bool,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// DE: Das eigene Konto. EN: Our own account.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Me {
    pub uid: u32,
    pub gid: u32,
    pub group_private: bool,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// DE: Können fremde Konten im Ordner Einträge anlegen, umbenennen oder ersetzen? Eigentümer muss
/// das eigene Konto oder root sein; ohne Sticky-Bit darf weder „andere“ noch eine nicht private
/// Gruppe schreiben. Mit Sticky-Bit können Fremde eigene Einträge weder umbenennen noch ersetzen.
/// EN: Can other accounts create, rename or replace entries in the directory? The owner must be our
/// account or root; without the sticky bit neither "others" nor a non-private group may write. With
/// the sticky bit others can neither rename nor replace our entries.
pub(crate) fn foreign_writable(dir: DirFacts, me: Me) -> bool {
    let trusted_owner = dir.owner == me.uid || dir.owner == 0;
    let sticky = dir.mode & 0o1000 != 0;
    let others = dir.mode & 0o002 != 0;
    // DE: Mit ACL kann die Maske benannten Konten Schreibrecht geben → keine Ausnahme für die
    //     private Gruppe. EN: With an ACL the mask may grant named accounts write access → no
    //     private-group exception.
    let group = dir.mode & 0o020 != 0 && !(dir.group == me.gid && me.group_private && !dir.acl);
    !trusted_owner || (!sticky && (others || group))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
/// DE: Können fremde Konten im Ordner neue Einträge anlegen? Wie [`foreign_writable`], aber ohne
/// Ausnahme für das Sticky-Bit: Es schützt vorhandene Einträge, nicht freie Namen. Nötig für
/// „prüfen, dann umbenennen“ – im eigenen Sticky-Ordner würde ein fremd angelegtes Ziel ersetzt
/// (Review #440).
/// EN: Can other accounts create new entries in the directory? Like [`foreign_writable`], but
/// without the sticky-bit exception: it protects existing entries, not free names. Needed for
/// "check, then rename" – in our own sticky directory a target created by others would be
/// replaced (review #440).
pub(crate) fn foreign_creatable(dir: DirFacts, me: Me) -> bool {
    let without_sticky = DirFacts {
        mode: dir.mode & !0o1000,
        ..dir
    };
    foreign_writable(without_sticky, me)
}

/// DE: Marker für I/O-Hilfen, die nur `io::Result` liefern; wird zu `shared_directory`.
/// EN: Marker for I/O helpers that only return `io::Result`; becomes `shared_directory`.
#[derive(Debug)]
pub(crate) struct SharedDirectory;

impl std::fmt::Display for SharedDirectory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("shared_directory")
    }
}

impl std::error::Error for SharedDirectory {}

/// DE: Linux: Im Ordner von `path` dürfen fremde Konten keine Einträge anlegen (auch nicht mit
/// Sticky-Bit), sonst ein `PermissionDenied` mit [`SharedDirectory`]. Für Hilfen mit `io::Result`.
/// EN: Linux: other accounts must not be able to create entries in the directory of `path` (not
/// even with the sticky bit), else `PermissionDenied` with [`SharedDirectory`]. For `io::Result`
/// helpers.
#[cfg(target_os = "linux")]
pub(crate) fn ensure_no_foreign_names_io(path: &Path) -> std::io::Result<()> {
    if foreign_creatable(facts_of(parent_of(path))?, me()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            SharedDirectory,
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn parent_of(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// DE: Linux: Eine geheime Ausgabe (Klartext, Schlüssel, Faktor) darf für niemand anderen lesbar oder
/// betretbar sein. `0600`/`0700` wirken nicht überall: Auf FAT bestimmen die Mount-Optionen
/// (`fmask`/`dmask`) die Rechte. Geprüft wird das angelegte Objekt, bevor Geheimes hineinkommt,
/// sonst [`crate::Error::InvalidInput`] (`readable_by_others`) (Review #440). Andere Systeme: erlaubt.
/// EN: Linux: a secret output (plaintext, key, factor) must not be readable or enterable by anyone
/// else. `0600`/`0700` do not apply everywhere: on FAT the mount options (`fmask`/`dmask`) decide.
/// The created object is checked before anything secret goes in, else
/// [`crate::Error::InvalidInput`] (`readable_by_others`) (review #440). Other systems: allowed.
#[cfg_attr(not(target_os = "linux"), allow(clippy::unnecessary_wraps))] // DE/EN: gleiche Signatur / same signature
pub(crate) fn ensure_private(meta: &std::fs::Metadata) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        #[cfg(test)]
        let mode = crate::fs_test_switches::masked(meta.mode(), meta.is_dir());
        #[cfg(not(test))]
        let mode = meta.mode();
        let other_access = mode & 0o077;
        require_protection(other_access == 0)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = meta;
    Ok(())
}

/// DE: Linux: Ordner von `path` darf nicht fremd beschreibbar sein, sonst
/// [`crate::Error::InvalidInput`] (`shared_directory`). Andere Systeme: immer erlaubt.
/// EN: Linux: the directory of `path` must not be foreign-writable, else
/// [`crate::Error::InvalidInput`] (`shared_directory`). Other systems: always allowed.
#[cfg_attr(not(target_os = "linux"), allow(clippy::unnecessary_wraps))] // DE/EN: gleiche Signatur / same signature
pub(crate) fn ensure_unshared_parent(path: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        if foreign_writable(facts_of(parent_of(path))?, me()) {
            return Err(crate::Error::InvalidInput {
                field: "shared_directory",
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = path;
    Ok(())
}

/// DE: Linux: Rechte, Besitz und ACL eines Ordners. EN: Linux: mode, ownership and ACL of a directory.
#[cfg(target_os = "linux")]
pub(crate) fn facts_of(dir: &Path) -> std::io::Result<DirFacts> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(dir)?;
    if !meta.is_dir() {
        return Err(std::io::ErrorKind::NotADirectory.into());
    }
    Ok(DirFacts {
        owner: meta.uid(),
        group: meta.gid(),
        mode: meta.mode(),
        acl: has_access_acl(dir),
    })
}

/// DE: Linux: Können fremde Konten die offene Datei ändern? Gleiche Regel wie für Ordner ohne Sticky-Bit
/// ([`foreign_writable`]): fremder Eigentümer, „andere“ oder eine nicht private Gruppe mit Schreibrecht (#129).
/// EN: Linux: can other accounts change the open file? Same rule as for directories without the sticky
/// bit ([`foreign_writable`]): foreign owner, "others" or a non-private group with write access (#129).
/// # Errors
/// DE/EN: `fstat`.
#[cfg(all(target_os = "linux", feature = "api"))]
pub(crate) fn foreign_writable_file(file: &std::fs::File) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    let facts = DirFacts {
        owner: meta.uid(),
        group: meta.gid(),
        mode: meta.mode() & !0o1000,
        acl: handle_has_access_acl(file),
    };
    Ok(foreign_writable(facts, me()))
}

/// DE: Linux: hat der Ordner eine Zugriffs-ACL? Unklare Fehler zählen als „ja“ (lehnt eher ab).
/// EN: Linux: does the directory have an access ACL? Unclear errors count as "yes" (fail closed).
/// DE: Über einen geöffneten Deskriptor (`fgetxattr`): Die Sandbox erlaubt nur das und damit nur
/// Ordner, die Landlock öffnen lässt. EN: Via an opened descriptor (`fgetxattr`): the sandbox only
/// allows that, and thus only directories that Landlock lets us open.
#[cfg(target_os = "linux")]
fn has_access_acl(dir: &Path) -> bool {
    use std::os::unix::fs::OpenOptionsExt;
    // DE: O_DIRECTORY: eine FIFO an dieser Stelle blockiert das Öffnen nicht (#434).
    // EN: O_DIRECTORY: a FIFO at this place does not block the open (#434).
    let Ok(handle) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(dir)
    else {
        return true;
    };
    handle_has_access_acl(&handle)
}

#[cfg(target_os = "linux")]
fn handle_has_access_acl(handle: &std::fs::File) -> bool {
    match rustix::fs::fgetxattr_query(handle, "system.posix_acl_access") {
        Ok(len) => len > 0,
        Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP) => false,
        Err(_) => true,
    }
}

#[cfg(test)]
#[path = "fs_policy_tests.rs"]
mod tests;
