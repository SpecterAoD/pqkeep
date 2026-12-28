//! Explicit consent for secret outputs on file systems without private permissions (#412).

use clap::ArgMatches;
use dialoguer::Confirm;
use dialoguer::theme::ColorfulTheme;
use std::path::PathBuf;

use super::io::{CliResult, code};

pub(super) const FLAG_HELP: &str =
    "Explicitly allow secret output without effective private file permissions";

/// Arguments of an operation that writes one secret file and publishes nothing before it; only these
/// are retried automatically.
fn single_secret(matches: &ArgMatches) -> Option<&ArgMatches> {
    let (name, m) = matches.subcommand()?;
    match (name, m.subcommand()?) {
        ("age", ("keygen" | "import" | "decrypt", sub)) | ("pgp", ("keygen" | "decrypt", sub)) => {
            Some(sub)
        }
        _ => None,
    }
}

pub(super) fn retry_safe(matches: &ArgMatches) -> bool {
    single_secret(matches).is_some()
}

pub(super) const WARNING: &str = "Warning: Every account on this computer and anyone holding the medium can read the output; depending on permissions they may also change it. Continue? Use a private directory or umask=077 instead.";

fn confirm() -> bool {
    Confirm::with_theme(&ColorfulTheme::default())
        .with_prompt(WARNING)
        .default(false)
        .interact_opt()
        .ok()
        .flatten()
        .unwrap_or(false)
}

struct Restore(bool);

impl Drop for Restore {
    fn drop(&mut self) {
        let _ = pqkeep_cli::io::allow_unprotected_target(self.0);
    }
}

fn call(action: &mut impl FnMut() -> CliResult, allow: bool) -> CliResult {
    let _restore = Restore(pqkeep_cli::io::allow_unprotected_target(allow));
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
            // Never restart after a probe: a later protection change must abort.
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

fn preflight(matches: &ArgMatches) -> Option<CliResult> {
    let target = single_secret(matches)?.get_one::<PathBuf>("out")?;
    let probe = pqkeep_cli::io::probe_secret_file(target);
    Some(probe.map_err(|e| super::io::Failure::from_error(&e)))
}

pub(super) fn run(
    explicit: bool,
    can_prompt: bool,
    matches: &ArgMatches,
    action: impl FnMut() -> CliResult,
) -> CliResult {
    run_with_preflight(explicit, can_prompt, || preflight(matches), action, confirm)
}

#[cfg(test)]
#[path = "unprotected_target_tests.rs"]
mod tests;
