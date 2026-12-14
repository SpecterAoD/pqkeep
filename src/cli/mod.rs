//! DE: Kommandozeile `pqkeep`. Nutzt ausschließlich die Core-API der Bibliothek.
//! Beim Start: Prozesshärtung, Warnung bei root, Sprache aus `--lang` bzw. System.
//! Ohne Argumente im Terminal: interaktives Menü.
//! EN: Command line `pqkeep`. Uses the library's core API only.
//! On start: process hardening, warning when root, language from `--lang` or system.
//! Without arguments in a terminal: interactive menu.

mod access;
mod anonymous;
mod args;
mod args_files;
mod check_cmd;
mod context;
mod context_child;
mod context_dialog;
mod context_dialog_many;
mod context_many;
mod context_sign;
mod dialog;
mod dialog_text;
mod factor_cmd;
mod factor_ui;
mod files_cmd;
mod files_json;
mod files_many;
mod guide;
mod help;
mod hidden_sender;
mod inspect_json;
mod inspect_v2;
mod integrate;
mod integrate_text;
mod io;
mod json_out;
mod keys;
mod list_cmd;
mod list_json;
mod list_text;
mod many_text;
mod memlock_hint;
mod menu;
mod notices;
mod preview;
mod privacy;
mod recipients;
mod recipients_ui;
mod rekey_cmd;
mod rekey_input;
mod rekey_text;
mod sandbox;
mod secret_input;
#[cfg(feature = "api")]
mod serve;
#[cfg(feature = "api")]
mod serve_text;
mod sign_cmd;
mod sign_text;
mod signing;
mod stream_cmd;
mod temps;
mod terminal_input;
#[cfg(target_os = "linux")]
mod terminal_input_linux;
#[cfg(target_os = "linux")]
mod terminal_mode;
#[cfg_attr(
    not(any(target_os = "linux", windows)),
    path = "terminal_secret_legacy.rs"
)]
mod terminal_secret;
mod text;
mod text_de;
mod text_en;
mod topics_de;
mod topics_en;
mod unattended;
mod unlock;
mod unprotected_target;
mod validate;

use std::io::IsTerminal;

use clap::ArgMatches;
use std::process::ExitCode;

use pqkeep::hardening::sandbox::Profile;
use pqkeep::hardening::{self, HardeningReport, memlock};
use pqkeep::security::Lang;

use self::io::{CliResult, Failure, code, finish};
use self::text::{Texts, texts};

/// DE: Einstiegspunkt der CLI. EN: CLI entry point.
pub fn run() -> ExitCode {
    let report = hardening::harden_process();
    #[cfg(target_os = "linux")]
    if !report.complete() {
        // DE: Vor argv-/Dialog-/Secret-Eintritt verweigern, nicht bloß warnen.
        // EN: Refuse before argv/dialog/secret ingress instead of merely warning.
        eprintln!("Prozessschutz nicht nachgewiesen / process protection unavailable");
        return ExitCode::FAILURE;
    }
    let argv: Vec<String> = std::env::args().collect();
    let lang = args::detect_lang(&argv);
    let t = texts(lang);
    warn_if_root(t);
    preview::show(t);
    let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let result = if argv.len() <= 1 && interactive {
        menu::run(t, lang, |a| run_child(&a, lang))
    } else {
        execute(&argv, lang, report)
    };
    finish(result, t)
}

/// DE: Menüaktion als eigener Prozess mit voller Sandbox (Landlock lässt sich nicht
/// lockern; der Menü-Prozess selbst verarbeitet keine Passphrasen oder Schlüssel).
/// Fehlermeldungen gibt der Kindprozess selbst aus.
/// EN: Menu action as its own process with the full sandbox (Landlock cannot be
/// relaxed; the menu process itself handles no passphrases or keys). The child
/// prints its own error messages.
fn run_child(argv: &[String], lang: Lang) -> CliResult {
    let fail = |e: std::io::Error| Failure::from_error(&e.into(), lang);
    let exe = std::env::current_exe().map_err(fail)?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(argv.iter().skip(1));
    preview::mark_child(&mut cmd);
    let status = cmd.status().map_err(fail)?;
    if status.success() {
        Ok(())
    } else {
        Err(Failure::new(code::ERROR, ""))
    }
}

fn print_hardening(t: &Texts, report: HardeningReport) {
    let lock = memlock::stats();
    eprintln!(
        "{}: core_dumps_disabled={} not_dumpable={} wer_heap_reporting_disabled={} locked_pages={} failed_locks={}",
        t.msg_hardening,
        report.core_dumps_disabled,
        report.not_dumpable,
        report.wer_heap_reporting_disabled,
        lock.locked_pages,
        lock.failed_attempts
    );
}

/// DE: Befehle mit `--json` (#85, `docs/en/user/JSON.md`). EN: Commands with `--json`.
fn dispatch_json(t: &Texts, lang: Lang, name: &str, m: &ArgMatches) -> CliResult {
    match name {
        "encrypt" => json_out::run(name, || files_json::encrypt(t, lang, m)),
        "decrypt" => json_out::run(name, || files_json::decrypt(t, lang, m)),
        "check" => json_out::run(name, || check_cmd::json(t, lang, m)),
        "list" => list_cmd::run_json(t, lang, m),
        "inspect" => json_out::run(name, || inspect_json::run(lang, m)),
        "verify" => json_out::run(name, || sign_cmd::verify_json(lang, m)),
        _ => Err(Failure::new(code::USAGE, "")),
    }
}

/// DE: Führt den geparsten Befehl aus. EN: Runs the parsed command.
fn dispatch(
    t: &Texts,
    lang: Lang,
    matches: &ArgMatches,
    sandboxed: bool,
    verbose: bool,
) -> CliResult {
    if let Some((name, m)) = matches.subcommand()
        && json_out::wanted(m)
    {
        return dispatch_json(t, lang, name, m);
    }
    match matches.subcommand() {
        Some(("generate", m)) => keys::generate(t, lang, m),
        Some(("factor", m)) => factor_cmd::create(lang, m),
        Some(("rekey", m)) => rekey_cmd::run(t, lang, m),
        Some(("export", m)) => keys::export(t, lang, m),
        Some(("inspect", m)) => keys::inspect(t, lang, m),
        Some(("validate", m)) => validate::validate(t, lang, m),
        Some(("passphrase", m)) => validate::passphrase(t, lang, m),
        Some(("encrypt", m)) => files_cmd::encrypt(t, lang, m),
        Some(("decrypt", m)) => files_cmd::decrypt(t, lang, m),
        Some(("check", m)) => check_cmd::run(t, lang, m),
        Some(("list", m)) => list_cmd::run(t, lang, m),
        Some(("sign", m)) => sign_cmd::sign(t, lang, m),
        Some(("verify", m)) => sign_cmd::verify(lang, m),
        Some(("help", m)) => help::help(t, lang, m),
        Some(("completions", m)) => {
            help::completions(lang, m);
            Ok(())
        }
        Some(("man", _)) => help::man(lang),
        Some(("integrate", m)) => integrate::run(lang, m, sandboxed, verbose),
        Some(("context", m)) => context::run(t, lang, m),
        #[cfg(feature = "api")]
        Some(("serve", m)) => serve::serve(lang, m, sandboxed),
        _ => Err(Failure::new(code::USAGE, "")),
    }
}

/// DE: Parst und führt einen Befehl aus. EN: Parses and runs a command.
fn execute(argv: &[String], lang: Lang, report: HardeningReport) -> CliResult {
    let t = texts(lang);
    let matches = match args::build(lang).try_get_matches_from(argv) {
        Ok(m) => m,
        Err(e) => {
            if e.use_stderr() {
                eprintln!("{}", t.msg_usage_error);
                let _ = e.print();
                return Err(Failure::new(code::USAGE, ""));
            }
            let _ = e.print();
            return Ok(());
        }
    };
    unattended::configure(&matches);
    // DE: Geführter Ablauf (Terminal, fehlende Angaben) vor der Sandbox: er startet Kindprozesse.
    // EN: Guided flow (terminal, missing input) before the sandbox: it starts child processes.
    if let Some((name, m)) = matches.subcommand()
        && guide::wanted(name, m)
    {
        return guide::run(name, lang, m);
    }
    let sandboxed = !matches.get_flag("no-sandbox");
    if !sandboxed {
        sandbox::confirm_disabled(lang)?;
    }
    let verbose = matches.get_flag("verbose");
    if verbose {
        print_hardening(t, report);
    }
    // DE: Sandbox nach dem Parsen, vor jeder Eingabe und jedem Dateizugriff.
    // EN: Sandbox after parsing, before any input and any file access.
    if let Some((name, m)) = matches.subcommand() {
        // DE: Mit `--json` auch frühe Fehler als JSON. EN: With `--json` early errors as JSON too.
        let early = |f| json_out::early(name, m, f);
        if let Some(access) = access::for_command(name, m, lang).map_err(early)? {
            sandbox::enable(&Profile::Cli(access), sandboxed, verbose, lang).map_err(early)?;
        }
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
        lang,
        &matches,
        || dispatch(t, lang, &matches, sandboxed, verbose),
    )
}

#[cfg(target_os = "linux")]
fn warn_if_root(t: &Texts) {
    if notices::root_warning_wanted(
        rustix::process::geteuid().is_root(),
        notices::is_dialog_child(),
    ) {
        eprintln!("{}", t.msg_root_warning);
    }
}

#[cfg(not(target_os = "linux"))]
fn warn_if_root(t: &Texts) {
    // DE: Windows: Admin-Erkennung bräuchte eine unsafe-API; dokumentierte Lücke.
    // EN: Windows: admin detection would need an unsafe API; documented gap.
    let _ = t.msg_root_warning;
}
