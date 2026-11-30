//! DE: Gemeinsame Dateihilfen für atomares Schreiben (Container und Datei-
//! verschlüsselung): Temporärname im Zielordner, Anlegen mit `create_new` (Linux
//! 0600), Veröffentlichen ohne Überschreiben per Hardlink, fsync des Ordners.
//!
//! EN: Shared file helpers for atomic writing (container and file encryption):
//! temporary name in the target directory, creation with `create_new` (Linux
//! 0600), publishing without overwriting via hard link, fsync of the directory.

use std::fs;
#[cfg(not(any(target_os = "linux", windows)))]
use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::OnceLock;

use crate::files::{ConfidentialPath, ConfidentialText};
use crate::fs_identity::{
    Identity, is_own, link_handle, release_name, rename_handle, replaced, verify,
};
use crate::{Error, Result};

// DE: Nur Lib-Tests erhalten einen Wrapper. EN: Only lib tests receive a wrapper.
#[cfg(not(test))]
pub(crate) type OutputFile = fs::File;
#[cfg(test)]
use crate::fault_io_tests::{Point, checkpoint};
#[cfg(test)]
pub(crate) use crate::fault_writer_tests::OutputFile;

/// DE: Kennung dieses Prozesses für Temporärnamen (16 Hex), siehe [`set_temp_tag`].
/// EN: This process's tag for temporary names (16 hex), see [`set_temp_tag`].
static TEMP_TAG: OnceLock<ConfidentialText> = OnceLock::new();

/// DE: Legt einmal pro Prozess eine Kennung (genau 16 Hex-Kleinbuchstaben) fest, die in jeden
/// Temporärnamen kommt (`.<name>.tmp-<kennung><zufall>`). So kann ein aufrufender Prozess nach
/// einem Abbruch genau die Reste **dieses** Prozesses entfernen.
/// EN: Sets once per process a tag (exactly 16 lowercase hex) that goes into every temporary name
/// (`.<name>.tmp-<tag><random>`). A calling process can thus remove exactly **this** process's
/// leftovers after cancelling.
///
/// # Errors
/// DE/EN: [`Error::InvalidInput`] (Form / format, schon gesetzt / already set), [`Error::MemoryLock`].
pub fn set_temp_tag(tag: &str) -> Result<()> {
    let ok = tag.len() == 16
        && tag
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !ok {
        return Err(Error::InvalidInput { field: "temp_tag" });
    }
    TEMP_TAG
        .set(ConfidentialText::from_text(tag)?)
        .map_err(|_| Error::InvalidInput { field: "temp_tag" })
}

/// DE: Temporärer Name `.<name>.tmp-[<kennung>]<zufall>` neben `path`.
/// EN: Temporary name `.<name>.tmp-[<tag>]<random>` next to `path`.
///
/// # Errors
/// DE/EN: [`Error::InvalidInput`] (`path` ohne Dateinamen / without file name), [`Error::Rng`].
pub(crate) fn temp_path(path: &Path) -> Result<ConfidentialPath> {
    ConfidentialPath::temporary(path, TEMP_TAG.get())
}

/// DE: Neue Datei, darf nicht existieren (Linux 0600). EN: New file, must not exist (Linux 0600).
pub(crate) fn open_new(path: &Path) -> Result<OutputFile> {
    #[cfg(test)]
    checkpoint(path, Point::BeforeOpen)?;
    #[cfg(any(target_os = "linux", windows))]
    let file = crate::files::native_path::create_file(path)?;
    #[cfg(not(any(target_os = "linux", windows)))]
    let file = {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path)?
    };
    #[cfg(test)]
    let file = OutputFile::new(file, path);
    Ok(file)
}

/// DE: Linux: namenlose Datei (`O_TMPFILE`) im Ordner von `pseudo` – nach Kill oder Absturz bleibt
/// kein benannter Rest (#338). `Ok(None)`, wenn das Dateisystem es nicht kann oder die Datei nicht
/// über ihren Deskriptor veröffentlicht werden könnte; dann nimmt der Aufrufer [`open_new`].
/// `pseudo` (der Temporärname) dient nur Tests und Meldungen.
/// EN: Linux: unnamed file (`O_TMPFILE`) in the directory of `pseudo` – no named leftover after a
/// kill or crash (#338). `Ok(None)` if the file system cannot or the file could not be published
/// via its descriptor; the caller then uses [`open_new`]. `pseudo` (the temporary name) only serves
/// tests and messages.
#[cfg(target_os = "linux")]
pub(crate) fn open_unnamed(pseudo: &Path) -> Result<Option<OutputFile>> {
    #[cfg(test)]
    if NAMED_ONLY.with(std::cell::Cell::get) {
        return Ok(None);
    }
    #[cfg(test)]
    checkpoint(pseudo, Point::BeforeOpen)?;
    let dir = pseudo
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let Some(file) = crate::files::native_publish::unnamed(dir)? else {
        return Ok(None);
    };
    if crate::fs_identity::handle_path(&file)?.is_none() {
        return Ok(None);
    }
    #[cfg(test)]
    let file = OutputFile::new(file, pseudo);
    Ok(Some(file))
}

#[cfg(test)]
thread_local! {
    static NAMED_ONLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// DE: Nur Tests: benannte Temporärdateien erzwingen (wie auf Dateisystemen ohne `O_TMPFILE`),
/// solange der Rückgabewert lebt. EN: Tests only: force named temporary files (as on file systems
/// without `O_TMPFILE`) while the returned value lives.
#[cfg(test)]
pub(crate) fn named_temps_only() -> impl Drop {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            NAMED_ONLY.with(|f| f.set(false));
        }
    }
    NAMED_ONLY.with(|f| f.set(true));
    Reset
}

/// DE: Außer Linux keine namenlosen Dateien. EN: No unnamed files outside Linux.
#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)] // DE/EN: gleiche Signatur wie unter Linux / same signature as on Linux
pub(crate) fn open_unnamed(_pseudo: &Path) -> std::io::Result<Option<OutputFile>> {
    Ok(None)
}

/// DE: Zweites Handle auf die geschriebene Datei, um sie unabhängig vom Namen zu veröffentlichen
/// und zu prüfen (#338). EN: Second handle to the written file to publish and verify it
/// independent of its name (#338).
pub(crate) fn handle_of(file: &OutputFile) -> std::io::Result<fs::File> {
    #[cfg(not(test))]
    return file.try_clone();
    #[cfg(test)]
    file.try_clone_file()
}

/// DE: Veröffentlicht die über `handle` offene Datei `temp` als `path`, ohne zu überschreiben.
/// EN: Publishes the file `temp`, open via `handle`, as `path` without overwriting.
pub(crate) fn publish_no_overwrite(temp: &Path, handle: &fs::File, path: &Path) -> Result<()> {
    publish(temp, handle, path, true)
}

/// DE: Rekey: ohne Hardlinks kein unsicherer Fallback. EN: Rekey: no weak fallback without links.
pub(crate) fn publish_no_overwrite_strict(
    temp: &Path,
    handle: &fs::File,
    path: &Path,
) -> Result<()> {
    publish(temp, handle, path, false)
}

/// DE: Linux: über den Deskriptor verlinken, sonst über den Namen. EN: Link via descriptor or name.
fn link(temp: &Path, handle: &fs::File, path: &Path) -> Result<()> {
    if link_handle(handle, path)? {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    return crate::files::native_publish::link(temp, path, false);
    #[cfg(not(target_os = "linux"))]
    fs::hard_link(temp, path).map_err(Into::into)
}

fn publish(temp: &Path, handle: &fs::File, path: &Path, allow_fallback: bool) -> Result<()> {
    let id = Identity::of(handle)?;
    #[cfg(test)]
    checkpoint(temp, Point::BeforePublish)?;
    #[cfg(test)]
    let linked = checkpoint(temp, Point::BeforeHardLink)
        .map_err(Error::from)
        .and_then(|()| link(temp, handle, path));
    #[cfg(not(test))]
    let linked = link(temp, handle, path);
    match linked {
        Ok(()) => {
            #[cfg(test)]
            checkpoint(temp, Point::AfterPublish)?;
            // DE: Abweichung: Fehler melden, aber nichts unter dem Zielnamen entfernen – der Eintrag
            //     ist dann nicht nachweislich unserer (Codex-Fund #358).
            // EN: Mismatch: report an error but remove nothing under the target name – the entry
            //     is then not provably ours (Codex finding #358).
            verify(path, &id)?;
            #[cfg(test)]
            checkpoint(temp, Point::BeforeRemoveFile)?;
            // DE: Nur den eigenen Temporärnamen entfernen. EN: Only remove our own temporary name.
            if is_own(temp, &id)? {
                release_name(temp, handle)?;
            }
            Ok(())
        }
        // DE: Dateisysteme ohne Hardlinks (z. B. FAT): Umbenennen ohne Ersetzen, danach prüfen.
        // EN: File systems without hard links (e.g. FAT): rename without replacing, then verify.
        Err(Error::Io(ErrorKind::Unsupported)) if allow_fallback => {
            #[cfg(test)]
            checkpoint(temp, Point::BeforeRename)?;
            if !is_own(temp, &id)? {
                return Err(replaced().into());
            }
            rename_handle(handle, temp, path, false)?;
            #[cfg(test)]
            checkpoint(path, Point::AfterPublish)?;
            verify(path, &id)
        }
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
/// DE: fsync des Elternordners (best effort). EN: fsync of the parent directory (best effort).
pub(crate) fn sync_dir(path: &Path) -> Result<()> {
    #[cfg(test)]
    if checkpoint(path, Point::BeforeDirSync).is_err() {
        return Ok(());
    }
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // DE: Best effort: Ordnereintrag dauerhaft machen. EN: Best effort: persist the dir entry.
    #[cfg(target_os = "linux")]
    return crate::files::native_publish::sync_directory(dir);
    #[cfg(not(target_os = "linux"))]
    {
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    }
}
