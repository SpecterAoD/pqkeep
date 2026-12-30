//! Command line `pqkeep`. Uses the library's core API only.
//! On start: process hardening, warning when root.
//! Without a command clap shows the help.

// They panic if the reader is gone (#508); use `out!` and `note!`.
#![deny(clippy::print_stdout, clippy::print_stderr)]

#[macro_use]
mod output;

mod age_cmd;
mod args;
mod help;
mod inspect_json;
mod io;
mod json_out;
mod keys;
mod memlock_hint;
mod paths;
mod pgp_cmd;
mod pgp_messages;
mod pgp_revoke;
mod rekey_cmd;
mod rekey_input;
mod rekey_text;
mod secret_input;
mod secretmem;
mod temps;
mod terminal_input;
mod terminal_input_linux;
mod terminal_mode;
mod terminal_secret;
mod text;
mod topics;
mod unattended;
mod unlock;
mod unprotected_target;
mod validate;

use std::ffi::OsString;
use std::io::IsTerminal;

use clap::ArgMatches;
use std::process::ExitCode;

use pqkeep_cli::hardening::{self, HardeningReport};

use self::io::{CliResult, Failure, code, finish};

/// CLI entry point.
pub fn run() -> ExitCode {
    let report = hardening::harden_process();
    if !report.complete() {
        // Refuse before argv/secret ingress instead of merely warning.
        note!("process protection unavailable");
        return ExitCode::FAILURE;
    }
    let argv: Vec<OsString> = std::env::args_os().collect();
    warn_if_root();
    let result = execute(&argv, report);
    finish(result)
}

fn print_hardening(report: HardeningReport) {
    note!(
        "{}: core_dumps_disabled={} not_dumpable={}",
        text::MSG_HARDENING,
        report.core_dumps_disabled,
        report.not_dumpable
    );
}

/// Commands with `--json`.
fn dispatch_json(name: &str, m: &ArgMatches) -> CliResult {
    match name {
        "inspect" => json_out::run(name, || inspect_json::run(m)),
        _ => Err(Failure::new(code::USAGE, "")),
    }
}

/// Runs the parsed command.
fn dispatch(matches: &ArgMatches) -> CliResult {
    if let Some((name, m)) = matches.subcommand()
        && json_out::wanted(m)
    {
        return dispatch_json(name, m);
    }
    match matches.subcommand() {
        Some(("rekey", m)) => rekey_cmd::run(m),
        Some(("inspect", m)) => keys::inspect(m),
        Some(("validate", m)) => validate::validate(m),
        Some(("passphrase", m)) => validate::passphrase(m),
        Some(("age", m)) => age_cmd::run(m),
        Some(("pgp", m)) => pgp_cmd::run(m),
        Some(("help", m)) => help::help(m),
        Some(("completions", m)) => help::completions(m),
        Some(("man", _)) => help::man(),
        _ => Err(Failure::new(code::USAGE, "")),
    }
}

/// Parses and runs a command.
fn execute(argv: &[OsString], report: HardeningReport) -> CliResult {
    let matches = match args::build().try_get_matches_from(argv) {
        Ok(m) => m,
        Err(mut e) => {
            if e.use_stderr() {
                note!("{}", text::MSG_USAGE_ERROR);
                hide_values(&mut e);
                let _ = e.print();
                return Err(Failure::new(code::USAGE, ""));
            }
            return output::written(e.print());
        }
    };
    unattended::configure(&matches);
    secretmem::configure(matches.get_flag("allow-without-secretmem"));
    if matches.get_flag("verbose") {
        print_hardening(report);
    }
    if let Some((name, m)) = matches.subcommand() {
        // With `--json` early errors as JSON too.
        paths::check(name, m).map_err(|f| json_out::early(name, m, f))?;
    }
    let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let can_prompt = interactive
        && !unattended::batch()
        && unprotected_target::retry_safe(&matches)
        && matches
            .subcommand()
            .is_none_or(|(_, m)| !json_out::wanted(m));
    unprotected_target::run(
        matches.get_flag("allow-unprotected-target"),
        can_prompt,
        &matches,
        || dispatch(&matches),
    )?;
    temps::after(&matches);
    Ok(())
}

/// Removes typed values from a usage error: a passphrase in the wrong place must not end up in a log.
/// Option names stay, as far as they look like one (lowercase letters and hyphens).
fn hide_values(error: &mut clap::Error) {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    let mut kinds = vec![ContextKind::InvalidSubcommand, ContextKind::InvalidValue];
    if error.kind() == ErrorKind::UnknownArgument {
        kinds.push(ContextKind::InvalidArg);
    }
    for kind in kinds {
        let Some(ContextValue::String(typed)) = error.get(kind) else {
            continue;
        };
        let option_name =
            typed.starts_with('-') && typed.chars().all(|c| c == '-' || c.is_ascii_lowercase());
        // An empty value is no value: clap then says that one is missing.
        if !typed.is_empty() && !option_name {
            let hidden = ContextValue::String("<not shown>".to_owned());
            error.insert(kind, hidden);
            // Tips such as "use '-- <typed>'".
            error.remove(ContextKind::Suggested);
        }
    }
}

fn warn_if_root() {
    if rustix::process::geteuid().is_root() {
        note!("{}", text::MSG_ROOT_WARNING);
    }
}
