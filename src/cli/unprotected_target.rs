//! DE: Bewusste Freigabe geheimer Ausgaben auf Dateisystemen ohne private Rechte (#412).
//! EN: Explicit consent for secret outputs on file systems without private permissions (#412).

use clap::ArgMatches;
use dialoguer::Confirm;
use dialoguer::theme::ColorfulTheme;
use pqkeep::files;
use pqkeep::security::Lang;
use std::path::{Path, PathBuf};

use super::io::{CliResult, code};

pub(super) fn flag_help(lang: Lang) -> &'static str {
    if lang == Lang::De {
        "Geheime Ausgaben trotz fehlender privater Dateirechte ausdrücklich erlauben"
    } else {
        "Explicitly allow secret output without effective private file permissions"
    }
}

/// DE: Nur Vorgänge ohne mögliche frühere Teilausgabe automatisch wiederholen.
/// EN: Automatically retry only operations that cannot have published an earlier partial output.
pub(super) fn retry_safe(matches: &ArgMatches) -> bool {
    match matches.subcommand() {
        Some(("generate" | "factor", _)) => true,
        Some(("decrypt", m)) => m
            .get_many::<PathBuf>("source")
            .is_some_and(|sources| sources.len() == 1),
        _ => false,
    }
}

pub(super) fn warning(lang: Lang) -> &'static str {
    if lang == Lang::De {
        "Warnung: Jedes Konto an diesem Rechner und jeder mit dem Datenträger kann die Ausgabe lesen; je nach Rechten auch verändern. Fortfahren? Eigener Ordner oder unter Linux umask=077 sind sichere Auswege."
    } else {
        "Warning: Every account on this computer and anyone holding the medium can read the output; depending on permissions they may also change it. Continue? Use a private directory or umask=077 on Linux instead."
    }
}

fn confirm(lang: Lang) -> bool {
    Confirm::with_theme(&ColorfulTheme::default())
        .with_prompt(warning(lang))
        .default(false)
        .interact_opt()
        .ok()
        .flatten()
        .unwrap_or(false)
}

struct Restore(bool);

impl Drop for Restore {
    fn drop(&mut self) {
        let _ = pqkeep::io::allow_unprotected_target(self.0);
    }
}

fn call(action: &mut impl FnMut() -> CliResult, allow: bool) -> CliResult {
    let _restore = Restore(pqkeep::io::allow_unprotected_target(allow));
    action()
}

fn run_with_prompt(
    explicit: bool,
    can_prompt: bool,
    mut action: impl FnMut() -> CliResult,
    prompt: impl FnOnce() -> bool,
) -> CliResult {
    let first = call(&mut action, explicit);
    if !explicit
        && can_prompt
        && matches!(first.as_ref(), Err(failure) if failure.code == code::UNPROTECTED_TARGET)
        && prompt()
    {
        return call(&mut action, true);
    }
    first
}

fn run_with_preflight(
    explicit: bool,
    can_prompt: bool,
    preflight: impl FnOnce() -> Option<CliResult>,
    mut action: impl FnMut() -> CliResult,
    prompt: impl FnOnce() -> bool,
) -> CliResult {
    if !explicit && can_prompt {
        match preflight() {
            // DE: Nach einer Probe nie neu starten: ein späterer Schutzwechsel muss abbrechen.
            // EN: Never restart after a probe: a later protection change must abort.
            Some(Ok(())) => return call(&mut action, false),
            Some(Err(failure)) if failure.code == code::UNPROTECTED_TARGET => {
                return if prompt() {
                    call(&mut action, true)
                } else {
                    Err(failure)
                };
            }
            Some(Err(failure)) => return Err(failure),
            None => {}
        }
    }
    run_with_prompt(explicit, can_prompt, action, prompt)
}

fn content(source: &Path) -> Option<files::Content> {
    match files::inspect(source) {
        Ok(header) => Some(header.content),
        Err(pqkeep::Error::Unsupported) => files::inspect_v2(source).ok().map(|h| h.content),
        Err(_) => None,
    }
}

fn preflight(matches: &ArgMatches, lang: Lang) -> Option<CliResult> {
    let (name, m) = matches.subcommand()?;
    let target = match name {
        "generate" | "factor" => m.get_one::<PathBuf>("out")?.clone(),
        "decrypt" if retry_safe(matches) => {
            let source = super::files_cmd::source(m);
            if super::privacy::restore(m, &source) {
                source
            } else {
                m.get_one::<PathBuf>("out").cloned().or_else(|| {
                    super::files_cmd::default_for(m, super::files_cmd::default_decrypted(&source))
                })?
            }
        }
        _ => return None,
    };
    let probe = if name == "decrypt" {
        if content(&super::files_cmd::source(m))? == files::Content::Directory {
            pqkeep::io::probe_secret_dir(&target)
        } else {
            pqkeep::io::probe_secret_file(&target)
        }
    } else {
        pqkeep::io::probe_secret_file(&target)
    };
    Some(probe.map_err(|e| super::io::Failure::from_error(&e, lang)))
}

pub(super) fn run(
    explicit: bool,
    can_prompt: bool,
    lang: Lang,
    matches: &ArgMatches,
    action: impl FnMut() -> CliResult,
) -> CliResult {
    run_with_preflight(
        explicit,
        can_prompt,
        || preflight(matches, lang),
        action,
        || confirm(lang),
    )
}

#[cfg(test)]
#[path = "unprotected_target_tests.rs"]
mod tests;
