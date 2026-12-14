//! DE: Bewusste Freigabe geheimer Ausgaben auf Dateisystemen ohne private Rechte (#412).
//! EN: Explicit consent for secret outputs on file systems without private permissions (#412).

use clap::ArgMatches;
use dialoguer::Confirm;
use dialoguer::theme::ColorfulTheme;
use pqkeep::files;
use pqkeep::security::Lang;
use std::path::PathBuf;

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
        let _ = files::allow_unprotected_target(self.0);
    }
}

fn call(action: &mut impl FnMut() -> CliResult, allow: bool) -> CliResult {
    let _restore = Restore(files::allow_unprotected_target(allow));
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

pub(super) fn run(
    explicit: bool,
    can_prompt: bool,
    lang: Lang,
    action: impl FnMut() -> CliResult,
) -> CliResult {
    run_with_prompt(explicit, can_prompt, action, || confirm(lang))
}

#[cfg(test)]
#[path = "unprotected_target_tests.rs"]
mod tests;
