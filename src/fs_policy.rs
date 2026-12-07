//! DE: Fremd beschreibbare Zielordner (#338). Benannte Zwischendateien und das Ersetzen eines Ziels
//! arbeiten unter Linux über Namen; in einem Ordner, in dem fremde Konten Einträge umbenennen oder
//! ersetzen können, wäre das angreifbar. Dort wird abgelehnt, bevor etwas angelegt wird. Namenlose
//! Ausgaben (`O_TMPFILE`) und Windows (Handles ohne „Löschen teilen“) sind nicht betroffen.
//! EN: Foreign-writable target directories (#338). Named staging files and replacing a target work
//! by name on Linux; in a directory where other accounts can rename or replace entries this would
//! be attackable. There the operation is refused before anything is created. Unnamed outputs
//! (`O_TMPFILE`) and Windows (handles without delete sharing) are not affected.

use std::path::Path;

use crate::Result;

/// DE: Ermittelt Angaben, die nach dem Start der Sandbox nicht mehr verfügbar sind (Gruppen über
/// NSS; `getegid` verbietet der Seccomp-Filter).
/// EN: Determines facts that are unavailable once the sandbox runs (groups via NSS; the seccomp
/// filter forbids `getegid`).
pub(crate) fn prime() {
    #[cfg(target_os = "linux")]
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
    let group = dir.mode & 0o020 != 0 && !(dir.group == me.gid && me.group_private);
    !trusted_owner || (!sticky && (others || group))
}

/// DE: Linux: Ordner von `path` darf nicht fremd beschreibbar sein, sonst
/// [`crate::Error::InvalidInput`] (`shared_directory`). Andere Systeme: immer erlaubt.
/// EN: Linux: the directory of `path` must not be foreign-writable, else
/// [`crate::Error::InvalidInput`] (`shared_directory`). Other systems: always allowed.
pub(crate) fn ensure_unshared_parent(path: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let meta = std::fs::metadata(dir)?;
        let facts = DirFacts {
            owner: meta.uid(),
            group: meta.gid(),
            mode: meta.mode(),
        };
        if foreign_writable(facts, me()) {
            return Err(crate::Error::InvalidInput {
                field: "shared_directory",
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
#[path = "fs_policy_tests.rs"]
mod tests;
