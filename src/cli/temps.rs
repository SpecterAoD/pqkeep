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
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use clap::ArgMatches;
use pqkeep::files;
use pqkeep::security::Lang;

use super::io::{CliResult, Failure, localize};

#[path = "temps_candidate.rs"]
mod candidate;
use candidate::Candidate;

/// DE: Mindestalter eines Rests. EN: Minimum age of a leftover.
const MIN_AGE: Duration = Duration::from_secs(600);

/// DE: Kindprozess des Kontextmenüs (`--temp-tag`): Dort fragt der Dialog, nicht das Kind – ein
/// Hinweis auf stderr würde sonst als Warnung „unvollständig“ angezeigt.
/// EN: Context-menu child (`--temp-tag`): the dialog asks there, not the child – a notice on
/// stderr would otherwise be shown as an "incomplete" warning.
static DIALOG_CHILD: AtomicBool = AtomicBool::new(false);

/// DE: Weiterer Name, nach dem dieser Vorgang Temporärausgaben benannt hat (`--original-name`:
/// nach der Quelle statt dem Ziel). EN: Further name this operation named temporary output after
/// (`--original-name`: after the source instead of the target).
static ALSO: Mutex<Option<PathBuf>> = Mutex::new(None);

/// DE: Beim nächsten [`check`] auch neben `base` suchen. EN: Also look next to `base` at the next [`check`].
pub(super) fn also(base: &Path) {
    if let Ok(mut slot) = ALSO.lock() {
        *slot = Some(base.to_path_buf());
    }
}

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

/// DE: Name einer PQKeep-Temporärausgabe für `base`? Bei zufälligen Containernamen (#315) zählt
/// jeder zufällige Name, denn der Rest eines früheren Laufs trägt einen anderen.
/// EN: Name of a PQKeep temporary output for `base`? For random container names (#315) any random
/// name counts, since an earlier run's leftover carries a different one.
pub(super) fn is_temp_name(name: &str, base: &str) -> bool {
    let Some((middle, hex)) = name
        .strip_prefix('.')
        .and_then(|rest| rest.rsplit_once(".tmp-"))
    else {
        return false;
    };
    let same = middle == base || (files::is_random_name(base) && files::is_random_name(middle));
    same && matches!(hex.len(), 16 | 32)
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// DE: Höchstzahl geprüfter Einträge je Rest. EN: Maximum number of entries checked per leftover.
const MAX_ENTRIES: usize = 100_000;

/// DE: Seit mindestens `MIN_AGE` unverändert – bei Ordnern **jeder** Eintrag darin (ein laufendes
/// Entpacken schreibt unterhalb, ohne die Zeit des Wurzelordners zu ändern; Codex-Fund #366).
/// Fehler oder zu viele Einträge gelten als „aktiv“ – im Zweifel wird nichts angeboten.
/// EN: Unchanged for at least `MIN_AGE` – for directories **every** entry inside (a running
/// extraction writes below without touching the root's time; Codex finding #366). Errors or too
/// many entries count as "active" – when in doubt nothing is offered.
fn old_enough(path: &Path, meta: &std::fs::Metadata) -> bool {
    let mut stack = vec![(path.to_path_buf(), meta.clone())];
    let mut seen = 0;
    while let Some((path, meta)) = stack.pop() {
        seen += 1;
        let age = meta
            .modified()
            .ok()
            .and_then(|t| SystemTime::now().duration_since(t).ok());
        if seen > MAX_ENTRIES || age.is_none_or(|age| age < MIN_AGE) {
            return false;
        }
        #[cfg(windows)]
        if std::os::windows::fs::MetadataExt::file_attributes(&meta) & 0x400 != 0 {
            return false;
        }
        if meta.file_type().is_dir() {
            let Ok(list) = std::fs::read_dir(&path) else {
                return false;
            };
            for entry in list {
                let Ok(child) =
                    entry.and_then(|e| std::fs::symlink_metadata(e.path()).map(|m| (e.path(), m)))
                else {
                    return false;
                };
                stack.push(child);
            }
        }
    }
    true
}

#[cfg(unix)]
fn own(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.uid() == rustix::process::geteuid().as_raw()
}

#[cfg(not(any(unix, windows)))]
fn own(_meta: &std::fs::Metadata) -> bool {
    true
}

/// DE: Reste neben `target`. EN: Leftovers next to `target`.
fn candidates(target: &Path) -> Vec<Candidate> {
    let (Some(base), dir) = (
        target.file_name().and_then(|n| n.to_str()),
        target.parent().filter(|p| !p.as_os_str().is_empty()),
    ) else {
        return Vec::new();
    };
    let dir = dir.unwrap_or(Path::new("."));
    #[cfg(target_os = "linux")]
    let Ok(parent) = candidate::parent(dir) else {
        return Vec::new();
    };
    #[cfg(target_os = "linux")]
    let Ok(anchored) = candidate::via(&parent) else {
        return Vec::new();
    };
    #[cfg(target_os = "linux")]
    let scan = anchored.as_path();
    #[cfg(not(target_os = "linux"))]
    let scan = dir;
    let Ok(list) = std::fs::read_dir(scan) else {
        return Vec::new();
    };
    let mut found: Vec<Candidate> = list
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| is_temp_name(n, base))
        })
        .filter_map(|e| {
            let path = dir.join(e.file_name());
            #[cfg(target_os = "linux")]
            return candidate::inspect(path, &parent).ok();
            #[cfg(windows)]
            return candidate::inspect_windows(path).ok();
            #[cfg(not(any(target_os = "linux", windows)))]
            {
                let meta = std::fs::symlink_metadata(&path).ok()?;
                (!meta.file_type().is_symlink() && own(&meta) && old_enough(&path, &meta))
                    .then_some(Candidate { path })
            }
        })
        .collect();
    found.sort_by(|a, b| a.path.cmp(&b.path));
    found
}

/// DE: Nach Abbruch nur im geschützten Zielordner aufräumen.
/// EN: After cancellation clean up only inside a protected destination.
#[cfg(target_os = "linux")]
pub(super) fn clean_tagged(dir: std::fs::File, matches: impl Fn(&str) -> bool) {
    let Ok(root) = candidate::via(&dir) else {
        return;
    };
    let Ok(list) = std::fs::read_dir(root) else {
        return;
    };
    let parent = std::sync::Arc::new(dir);
    for entry in list.flatten() {
        if entry.file_name().to_str().is_some_and(&matches)
            && let Ok(item) = candidate::acquire(entry.path(), &parent, false)
        {
            let _ = item.remove_checked(false);
        }
    }
}

#[cfg(test)]
fn find(target: &Path) -> Vec<PathBuf> {
    candidates(target).into_iter().map(|c| c.path).collect()
}

/// DE: Nach erfolgreichem Vorgang: Reste neben `target` melden bzw. nach Rückfrage entfernen.
/// EN: After a successful operation: report leftovers next to `target` or remove them on request.
pub(super) fn check(lang: Lang, target: &Path) {
    let mut found = candidates(target);
    if let Some(base) = ALSO.lock().ok().and_then(|mut slot| slot.take()) {
        found.extend(candidates(&base));
        found.sort_by(|a, b| a.path.cmp(&b.path));
        found.dedup_by(|a, b| a.path == b.path);
    }
    if found.is_empty() || DIALOG_CHILD.load(Ordering::Relaxed) {
        return;
    }
    // DE: Maskiert – Steuerzeichen im Namen dürfen das Terminal nicht steuern (Codex-Fund #366).
    // EN: Escaped – control characters in names must not drive the terminal (Codex finding #366).
    let names: Vec<String> = found
        .iter()
        .map(|p| super::files_cmd::shown(&p.path))
        .collect();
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
        let failed = found.iter().filter(|p| p.remove().is_err()).count();
        let done = localize("Reste entfernt / leftovers removed", lang);
        eprintln!("{done}: {}/{}", found.len() - failed, found.len());
    }
}

/// DE: Kontextmenü: nach Erfolg Reste neben den Zielen im Dialog nennen, Vorauswahl Nein.
/// EN: Context menu: after success name leftovers next to the targets in the dialog, default no.
pub(super) fn ask_dialog(dlg: &super::dialog::Dialog, lang: Lang, targets: &[PathBuf]) {
    let found: Vec<_> = targets.iter().flat_map(|t| candidates(t)).collect();
    if found.is_empty() {
        return;
    }
    let names: Vec<String> = found
        .iter()
        .map(|p| super::files_cmd::shown(&p.path))
        .collect();
    let question = localize(
        "Reste früherer abgebrochener Läufe gefunden (temporäre, evtl. unverschlüsselte Daten). Entfernen? / Leftovers of earlier aborted runs found (temporary, possibly unencrypted data). Remove them?",
        lang,
    );
    if dlg.question_no(&format!("{question}\n\n{}", names.join("\n"))) {
        let failed = found.iter().filter(|p| p.remove().is_err()).count();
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
