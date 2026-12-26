//! Opt-in rekey without format change; core validates backup and publication.
use std::path::PathBuf;

use clap::{ArgMatches, Command, value_parser};
use pqkeep::envelope::{Overwrite, RekeyFile, RekeyOptions};

use super::args::{base, flag, min_bits, opt, path};
use super::io::{self, CliResult, Failure, code};
use super::{rekey_input, rekey_text, text, unattended};

pub(super) fn command() -> Command {
    base("rekey", rekey_text::ABOUT, rekey_text::AFTER)
        .arg(path("file", text::ARG_KEYFILE))
        .arg(
            opt("out", rekey_text::OUT)
                .short('o')
                .required(true)
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(opt("backup", rekey_text::BACKUP).value_parser(value_parser!(PathBuf)))
        .arg(flag("force", text::ARG_FORCE))
        .arg(flag("yes", text::ARG_YES).requires("force"))
        .arg(flag("passphrase-stdin", rekey_text::STDIN))
        .arg(min_bits())
}

// Also called before the path check: a usage error even if the global file does not exist.
pub(super) fn check_input() -> CliResult {
    if unattended::pass_file().is_some() {
        return Err(Failure::new(code::USAGE, rekey_text::PASS_FILE));
    }
    Ok(())
}

pub(super) fn run(m: &ArgMatches) -> CliResult {
    check_input()?;
    let fail = |e| Failure::from_error(&e);
    let source = m.get_one::<PathBuf>("file").cloned().unwrap_or_default();
    let out = m.get_one::<PathBuf>("out").cloned().unwrap_or_default();
    let loaded = RekeyFile::open(&source, &pqkeep::KEY_ALGORITHMS).map_err(fail)?;
    let mut options = RekeyOptions::new(&out);
    options.backup = m.get_one::<PathBuf>("backup").map(PathBuf::as_path);
    if m.get_flag("force") {
        options.overwrite = Overwrite::Yes;
    }
    loaded.check(&options).map_err(fail)?;
    for warning in loaded.warnings() {
        note!("{}", io::file_warning(*warning));
    }
    if options.overwrite == Overwrite::Yes
        && out.exists()
        && !io::allow_overwrite(&out, true, m.get_flag("yes"))?
    {
        return Err(Failure::new(code::EXISTS, text::MSG_ABORTED));
    }
    let (old, new) = rekey_input::read(m)?;
    loaded.write(&options, &old, &new).map_err(fail)?;
    let shown = super::output::visible(&out.to_string_lossy());
    out!("{}: {shown}", rekey_text::CHANGED)?;
    note!("{}", rekey_text::HINT);
    Ok(())
}

pub(super) fn message(field: &str) -> Option<&'static str> {
    Some(match field {
        "rekey_backup" => "replacement requires a new separate backup (--backup)",
        "rekey_file" => {
            "rekey requires a bounded regular file without links; replacement without additional hard links"
        }
        "rekey_changed" => "source file changed; no further publication",
        "kdf_downgrade" => "KDF parameters must not be reduced",
        _ => return None,
    })
}
