//! Loading and unlocking a key container.

use std::path::Path;

use clap::ArgMatches;
use pqkeep_cli::Error;
use pqkeep_cli::envelope::{self, FileWarning, KeyFile, UnlockedKey};

use super::io::{CliResult, Failure, file_warning, read_passphrase_as};
use super::text;

/// Load a key file and print its warnings; every command that opens one goes through here or, for `rekey`,
/// uses [`load_error`] and [`warn`] (#336).
pub(super) fn load(path: &Path) -> CliResult<KeyFile> {
    let (key, warnings) =
        envelope::load(path, &pqkeep_cli::KEY_ALGORITHMS).map_err(|e| load_error(&e))?;
    warn(&warnings);
    Ok(key)
}

pub(super) fn warn(warnings: &[FileWarning]) {
    for warning in warnings {
        note!("{}: {}", text::MSG_WARNING, file_warning(*warning));
    }
}

/// Failure for a key file that was refused while loading.
pub(super) fn load_error(err: &Error) -> Failure {
    let mut failure = Failure::from_error(err);
    match err {
        Error::Unsupported => text::MSG_KEYFILE_UNSUPPORTED.clone_into(&mut failure.message),
        Error::InvalidInput {
            field: "json" | "magic",
        } => text::MSG_KEYFILE_UNREADABLE.clone_into(&mut failure.message),
        _ => {}
    }
    failure
}

/// Load a key file (print warnings) and unlock it with its passphrase.
pub(super) fn load_key(m: &ArgMatches, path: &Path) -> CliResult<UnlockedKey> {
    open_key(m, &load(path)?)
}

/// Unlock an already loaded key file with its passphrase.
pub(super) fn open_key(m: &ArgMatches, key: &KeyFile) -> CliResult<UnlockedKey> {
    let stdin = m.get_flag("passphrase-stdin");
    let pass = read_passphrase_as(stdin, false, text::PROMPT_KEY_PASSPHRASE)?;
    key.unlock(&pass).map_err(|e| Failure::from_error(&e))
}
