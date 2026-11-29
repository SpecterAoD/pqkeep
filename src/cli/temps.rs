//! DE: Temporärnamen auf der Kommandozeile (#338 PR 5): Kennung `--temp-tag` an die Bibliothek
//! geben und nach einem erfolgreichen Vorgang **Reste früherer, abgebrochener Läufe** neben dem
//! Ziel erkennen (`.<ziel>.tmp-<16|32 Hex>`, kein Symlink, unter Unix eigener Benutzer, älter als
//! zehn Minuten – ein parallel laufender Vorgang wird nie gestört). Interaktiv folgt eine Rückfrage
//! (Vorauswahl Nein), mit `--batch` oder ohne Terminal nur ein Hinweis auf stderr.
//! EN: Temporary names on the command line (#338 PR 5): pass the `--temp-tag` to the library and,
//! after a successful operation, detect **leftovers of earlier aborted runs** next to the target
//! (`.<target>.tmp-<16|32 hex>`, no symlink, own user on Unix, older than ten minutes – a run in
//! progress is never disturbed). Interactively a question follows (default no); with `--batch` or
//! without a terminal only a notice on stderr.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use clap::ArgMatches;
use pqkeep::files;
use pqkeep::security::Lang;

use super::io::{CliResult, Failure, localize};

/// DE: Mindestalter eines Rests. EN: Minimum age of a leftover.
const MIN_AGE: Duration = Duration::from_secs(600);

/// DE: Kindprozess des Kontextmenüs (`--temp-tag`): Dort fragt der Dialog, nicht das Kind – ein
/// Hinweis auf stderr würde sonst als Warnung „unvollständig“ angezeigt.
/// EN: Context-menu child (`--temp-tag`): the dialog asks there, not the child – a notice on
/// stderr would otherwise be shown as an "incomplete" warning.
static DIALOG_CHILD: AtomicBool = AtomicBool::new(false);

/// DE: Verstecktes `--temp-tag` (vom Kontextmenü) an die Bibliothek geben.
/// EN: Pass the hidden `--temp-tag` (from the context menu) to the library.
pub(super) fn apply_temp_tag(m: &ArgMatches, lang: Lang) -> CliResult {
    match m.get_one::<String>("temp-tag") {
        Some(tag) => {
            DIALOG_CHILD.store(true, Ordering::Relaxed);
            files::set_temp_tag(tag).map_err(|e| Failure::from_error(&e, lang))
        }
        None => Ok(()),
    }
}

/// DE: Name einer PQKeep-Temporärausgabe für `base`? EN: Name of a PQKeep temporary output for `base`?
pub(super) fn is_temp_name(name: &str, base: &str) -> bool {
    let Some(hex) = name
        .strip_prefix('.')
        .and_then(|rest| rest.strip_prefix(base))
        .and_then(|rest| rest.strip_prefix(".tmp-"))
    else {
        return false;
    };
    matches!(hex.len(), 16 | 32)
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn old_enough(meta: &std::fs::Metadata) -> bool {
    let age = meta
        .modified()
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok());
    age.is_some_and(|age| age >= MIN_AGE)
}

#[cfg(unix)]
fn own(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.uid() == rustix::process::geteuid().as_raw()
}

#[cfg(not(unix))]
fn own(_meta: &std::fs::Metadata) -> bool {
    true
}

/// DE: Reste neben `target`. EN: Leftovers next to `target`.
pub(super) fn find(target: &Path) -> Vec<PathBuf> {
    let (Some(base), dir) = (
        target.file_name().and_then(|n| n.to_str()),
        target.parent().filter(|p| !p.as_os_str().is_empty()),
    ) else {
        return Vec::new();
    };
    let dir = dir.unwrap_or(Path::new("."));
    let Ok(list) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = list
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| is_temp_name(n, base))
        })
        .filter(|e| {
            std::fs::symlink_metadata(e.path())
                .is_ok_and(|meta| !meta.file_type().is_symlink() && own(&meta) && old_enough(&meta))
        })
        .map(|e| dir.join(e.file_name()))
        .collect();
    found.sort();
    found
}

/// DE: Entfernt einen Rest (Datei oder Ordner, kein Symlink). EN: Removes a leftover.
pub(super) fn remove(path: &Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_dir() {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    }
}

/// DE: Nach erfolgreichem Vorgang: Reste neben `target` melden bzw. nach Rückfrage entfernen.
/// EN: After a successful operation: report leftovers next to `target` or remove them on request.
pub(super) fn check(lang: Lang, target: &Path) {
    let found = find(target);
    if found.is_empty() || DIALOG_CHILD.load(Ordering::Relaxed) {
        return;
    }
    let names: Vec<String> = found.iter().map(|p| p.display().to_string()).collect();
    let header = localize(
        "Reste früherer abgebrochener Läufe gefunden (temporäre, evtl. unverschlüsselte Daten) / leftovers of earlier aborted runs found (temporary, possibly unencrypted data)",
        lang,
    );
    eprintln!("{header} ({}):\n  {}", found.len(), names.join("\n  "));
    let interactive = !super::unattended::batch() && std::io::stdin().is_terminal();
    if !interactive {
        let hint = "Hinweis: interaktiv aufrufen, um sie zu entfernen, oder selbst löschen / note: run interactively to remove them, or delete them yourself";
        eprintln!("{}", localize(hint, lang));
        return;
    }
    let question = localize("Diese Reste entfernen? / remove these leftovers?", lang);
    let yes = dialoguer::Confirm::new()
        .with_prompt(question)
        .default(false)
        .interact()
        .unwrap_or(false);
    if yes {
        let failed = found.iter().filter(|p| remove(p).is_err()).count();
        let done = localize("Reste entfernt / leftovers removed", lang);
        eprintln!("{done}: {}/{}", found.len() - failed, found.len());
    }
}

/// DE: Kontextmenü: nach Erfolg Reste neben den Zielen im Dialog nennen, Vorauswahl Nein.
/// EN: Context menu: after success name leftovers next to the targets in the dialog, default no.
pub(super) fn ask_dialog(dlg: &super::dialog::Dialog, lang: Lang, targets: &[PathBuf]) {
    let found: Vec<PathBuf> = targets.iter().flat_map(|t| find(t)).collect();
    if found.is_empty() {
        return;
    }
    let names: Vec<String> = found.iter().map(|p| super::files_cmd::shown(p)).collect();
    let question = localize(
        "Reste früherer abgebrochener Läufe gefunden (temporäre, evtl. unverschlüsselte Daten). Entfernen? / Leftovers of earlier aborted runs found (temporary, possibly unencrypted data). Remove them?",
        lang,
    );
    if dlg.question_no(&format!("{question}\n\n{}", names.join("\n"))) {
        let failed = found.iter().filter(|p| remove(p).is_err()).count();
        if failed > 0 {
            let text = localize(
                "Nicht alle Reste entfernt / not all leftovers removed",
                lang,
            );
            dlg.warning(&format!("{text}: {failed}/{}", found.len()));
        }
    }
}

#[cfg(test)]
#[path = "temps_tests.rs"]
mod tests;
