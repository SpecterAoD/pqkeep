//! Reports a missing input file or target directory before the passphrase prompt and the slow key derivation.
//! Convenience only: the real checks happen on the opened files.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use clap::ArgMatches;
use pqkeep::Error;
use pqkeep::security::Lang;

use super::io::{CliResult, Failure, code};

fn existing(path: &Path, lang: Lang) -> CliResult {
    if path.exists() {
        Ok(())
    } else {
        Err(Failure::from_error(&Error::Io(ErrorKind::NotFound), lang))
    }
}

/// The directory in which `path` is created (`.` for a bare file name) must exist.
fn existing_parent(path: &Path, lang: Lang) -> CliResult {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    existing(parent.unwrap_or(Path::new(".")), lang)
}

/// Checks the paths named on the command line of the command `name`.
pub fn check(name: &str, m: &ArgMatches, lang: Lang) -> CliResult {
    // Report usage errors before "not found".
    if name == "rekey" {
        super::rekey_cmd::check_input(lang)?;
    }
    if let Some(file) = super::unattended::pass_file() {
        existing(file, lang)?;
    }
    let m = match name {
        "inspect" | "rekey" => m,
        "age" | "pgp" => {
            m.subcommand()
                .ok_or_else(|| Failure::new(code::USAGE, ""))?
                .1
        }
        _ => return Ok(()),
    };
    // `recipient` is a certificate file for `pgp` and text for `age` (then the type does not match).
    for id in [
        "file",
        "source",
        "identity",
        "key",
        "signature",
        "cert",
        "recipient",
    ] {
        for path in m
            .try_get_many::<PathBuf>(id)
            .ok()
            .flatten()
            .into_iter()
            .flatten()
        {
            existing(path, lang)?;
        }
    }
    for id in ["out", "backup"] {
        if let Ok(Some(path)) = m.try_get_one::<PathBuf>(id) {
            existing_parent(path, lang)?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "paths_tests.rs"]
mod tests;
