//! Command line definition (clap builder) with own headings and without "[default: …]" suffixes
//! (defaults are in the help text). A passphrase is never an argument.

use std::path::PathBuf;

use clap::{Arg, ArgAction, Command, value_parser};

use super::text;

/// Help topics.
pub const TOPICS: [&str; 6] = [
    "passphrase",
    "algorithms",
    "container",
    "files",
    "security",
    "verify",
];

/// Shells for completions.
pub const SHELLS: [&str; 3] = ["bash", "zsh", "fish"];

fn after(text: &str) -> String {
    format!("{text}\n\n{}", text::EXIT_CODES)
}

pub(super) fn flag(name: &'static str, help: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .help(help)
        .action(ArgAction::SetTrue)
}

pub(super) fn opt(name: &'static str, help: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .help(help)
        .hide_default_value(true)
        .hide_possible_values(true)
}

pub(super) fn path(name: &'static str, help: &'static str) -> Arg {
    Arg::new(name)
        .help(help)
        .required(true)
        .value_parser(value_parser!(PathBuf))
}

/// Example block for the help of a subcommand; `line` is the call without the program name.
pub(super) fn example(line: &str) -> String {
    format!("Example:\n  pqkeep {line}")
}

/// Common base of every command: headings, own help flag.
pub(super) fn base(name: &'static str, about: &'static str, after_text: &str) -> Command {
    Command::new(name)
        .about(about)
        .after_help(after(after_text))
        .help_template(format!(
            "{{about-with-newline}}\n{} {{usage}}\n\n{{all-args}}{{after-help}}",
            text::HEADING_USAGE
        ))
        .next_help_heading(text::HEADING_OPTIONS)
        .disable_help_flag(true)
        .arg(
            Arg::new("help")
                .short('h')
                .long("help")
                .help(text::FLAG_HELP)
                .action(ArgAction::Help),
        )
}

pub(super) fn out_args(required: bool) -> [Arg; 3] {
    [
        opt("out", text::ARG_OUT)
            .short('o')
            .required(required)
            .value_parser(value_parser!(PathBuf)),
        flag("force", text::ARG_FORCE),
        flag("yes", text::ARG_YES).requires("force"),
    ]
}

pub(super) fn profile() -> Arg {
    opt("profile", text::ARG_PROFILE)
        .default_value("standard")
        .value_parser(["standard", "hardened"])
}

/// `--min-bits` (128–256) for new passphrases.
pub(super) fn min_bits() -> Arg {
    opt("min-bits", text::ARG_MIN_BITS).value_parser(value_parser!(u32).range(128..=256))
}

fn help_commands() -> [Command; 3] {
    [
        base("help", text::HELP_ABOUT, text::HELP_AFTER).arg(
            Arg::new("topic")
                .help(text::ARG_TOPIC)
                .hide_possible_values(true)
                .value_parser(TOPICS),
        ),
        base("completions", text::COMPL_ABOUT, text::COMPL_AFTER).arg(
            Arg::new("shell")
                .help(text::ARG_SHELL)
                .required(true)
                .hide_possible_values(true)
                .value_parser(SHELLS),
        ),
        base("man", text::MAN_ABOUT, text::MAN_AFTER),
    ]
}

/// Full command line.
pub fn build() -> Command {
    base("pqkeep", text::APP_ABOUT, text::APP_AFTER)
        .version(pqkeep_cli::VERSION)
        .disable_version_flag(true)
        .disable_help_subcommand(true)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .arg(
            Arg::new("version")
                .short('V')
                .long("version")
                .help(text::FLAG_VERSION)
                .action(ArgAction::Version),
        )
        .args(global_args())
        .subcommand(super::age_cmd::command())
        .subcommand(super::pgp_cmd::command())
        .subcommand(super::rekey_cmd::command())
        .subcommands(pass_commands())
        .subcommand(
            base("inspect", text::INSPECT_ABOUT, text::INSPECT_AFTER)
                .arg(path("file", text::ARG_FILE))
                .arg(super::json_out::arg()),
        )
        .subcommands(help_commands())
}

/// Passphrase commands.
fn pass_commands() -> [Command; 2] {
    [
        base("validate", text::VALIDATE_ABOUT, text::VALIDATE_AFTER)
            .arg(flag("passphrase-stdin", text::ARG_PASSPHRASE_STDIN))
            .arg(min_bits()),
        base("passphrase", text::PASS_ABOUT, text::PASS_AFTER)
            .arg(
                Arg::new("count")
                    .help(text::ARG_COUNT)
                    .value_parser(value_parser!(usize))
                    .conflicts_with("length"),
            )
            .arg(
                opt("length", text::ARG_LENGTH)
                    .short('l')
                    .value_parser(value_parser!(usize)),
            )
            .arg(flag("no-ambiguous", text::ARG_NO_AMBIGUOUS))
            .arg(min_bits()),
    ]
}

/// Global switches (apply to all commands).
fn global_args() -> [Arg; 5] {
    [
        flag("verbose", text::ARG_VERBOSE).short('v').global(true),
        flag("allow-without-secretmem", super::secretmem::ARG_HELP).global(true),
        flag("batch", text::ARG_BATCH).global(true),
        flag(
            "allow-unprotected-target",
            super::unprotected_target::FLAG_HELP,
        )
        .global(true),
        opt("passphrase-file", text::ARG_PASSPHRASE_FILE)
            .global(true)
            .value_parser(value_parser!(PathBuf)),
    ]
}
