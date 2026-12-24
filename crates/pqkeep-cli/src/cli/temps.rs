//! Leftovers of earlier aborted runs (#338): after a successful operation, find temporary outputs next
//! to the target (`.<target>.tmp-<16|32 hex>`, regular file, own account (#465), older than ten
//! minutes – a run in progress is never disturbed). Interactively a question follows (default no);
//! with `--batch` or without a terminal only a notice on stderr.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use clap::ArgMatches;
use pqkeep::security::Lang;

use super::io::localize;

/// DE: Mindestalter eines Rests. EN: Minimum age of a leftover.
const MIN_AGE: Duration = Duration::from_secs(600);

/// Path for output: control characters are escaped so a file name can neither fake further output
/// lines nor drive the terminal (#287, #366).
fn shown(path: &Path) -> String {
    let mut out = String::new();
    for c in path.to_string_lossy().chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// Name of a PQKeep temporary output for `base`?
fn is_temp_name(name: &str, base: &str) -> bool {
    let Some((middle, hex)) = name
        .strip_prefix('.')
        .and_then(|rest| rest.rsplit_once(".tmp-"))
    else {
        return false;
    };
    middle == base
        && matches!(hex.len(), 16 | 32)
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Unchanged for at least `MIN_AGE`; unknown times count as "active".
fn old_enough(meta: &std::fs::Metadata) -> bool {
    meta.modified()
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_some_and(|age| age >= MIN_AGE)
}

/// DE: Reste neben `target`, je an das geprüfte Objekt gebunden (#338 Teil 4).
/// EN: Leftovers next to `target`, each bound to the inspected object (#338 part 4).
fn find(target: &Path) -> Vec<pqkeep::io::Leftover> {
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
    let mut found: Vec<pqkeep::io::Leftover> = list
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| is_temp_name(n, base))
        })
        .filter_map(|e| {
            let path = dir.join(e.file_name());
            // DE: Erst binden, dann prüfen – geprüft wird das gebundene Objekt.
            // EN: Bind first, then inspect – the bound object is what gets inspected.
            let bound = pqkeep::io::Leftover::bind(&path)?;
            let meta = std::fs::symlink_metadata(&path).ok()?;
            // DE: Eigentümer am gebundenen Handle (#465). EN: Owner on the bound handle (#465).
            let fits = meta.is_file() && bound.is_own() && old_enough(&meta);
            (fits && pqkeep::io::Leftover::bind(&path).as_ref() == Some(&bound)).then_some(bound)
        })
        .collect();
    found.sort_by(|a, b| a.path().cmp(b.path()));
    found
}

/// DE: Entfernt einen Rest nur, wenn unter dem Namen noch das geprüfte Objekt liegt.
/// EN: Removes a leftover only if the inspected object is still under the name.
fn remove(leftover: &pqkeep::io::Leftover) -> pqkeep::Result<()> {
    leftover.remove()
}

/// After a successful command with `--out`: look for leftovers next to its target.
pub(super) fn after(lang: Lang, matches: &ArgMatches) {
    let Some((_, m)) = matches.subcommand() else {
        return;
    };
    let m = m.subcommand().map_or(m, |(_, inner)| inner);
    if let Ok(Some(out)) = m.try_get_one::<PathBuf>("out") {
        check(lang, out);
    }
}

/// Report leftovers next to `target` or remove them on request.
fn check(lang: Lang, target: &Path) {
    let found = find(target);
    if found.is_empty() {
        return;
    }
    let names: Vec<String> = found.iter().map(|l| shown(l.path())).collect();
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

#[cfg(test)]
#[path = "temps_tests.rs"]
mod tests;
