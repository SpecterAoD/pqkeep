//! `pqkeep help [topic]`, `pqkeep completions <shell>`, `pqkeep man`.
//! Everything is generated locally, without network access.

use clap::ArgMatches;
use clap_complete::Shell;

use super::args;
use super::io::{CliResult, Failure, code};
use super::output;
use super::text;

/// Text of a help topic.
pub fn topic(name: &str) -> Option<&'static str> {
    super::topics::TOPICS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, text)| *text)
}

/// `pqkeep help`.
pub fn help(m: &ArgMatches) -> CliResult {
    if let Some(name) = m.get_one::<String>("topic") {
        let text = topic(name).ok_or_else(|| {
            Failure::new(code::USAGE, format!("{}: {name}", text::MSG_UNKNOWN_TOPIC))
        })?;
        out!("{text}")?;
    } else {
        output::written(args::build().print_long_help())?;
        out!("")?;
    }
    Ok(())
}

/// `pqkeep completions`.
pub fn completions(m: &ArgMatches) -> CliResult {
    let shell = match m.get_one::<String>("shell").map(String::as_str) {
        Some("zsh") => Shell::Zsh,
        Some("fish") => Shell::Fish,
        _ => Shell::Bash,
    };
    let mut cmd = args::build();
    // Into memory first: `generate` panics on write errors.
    let mut script = Vec::new();
    clap_complete::generate(shell, &mut cmd, "pqkeep", &mut script);
    output::raw(&script)
}

/// `pqkeep man` (roff on stdout).
pub fn man() -> CliResult {
    let mut page = Vec::new();
    output::written(clap_mangen::Man::new(args::build()).render(&mut page))?;
    output::raw(&page)
}
