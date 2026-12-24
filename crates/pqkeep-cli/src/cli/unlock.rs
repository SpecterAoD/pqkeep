//! Loading and unlocking a key container.

use std::path::Path;

use clap::ArgMatches;
use pqkeep::envelope::{self, KeyFile, UnlockedKey};

use super::io::{CliResult, Failure, file_warning, read_passphrase_as};
use super::text;

/// Load a key file (print warnings) and unlock it with its passphrase.
pub(super) fn load_key(m: &ArgMatches, path: &Path) -> CliResult<UnlockedKey> {
    let fail = |e: pqkeep::Error| Failure::from_error(&e);
    let (key, warnings) = envelope::load(path, &pqkeep::KEY_ALGORITHMS).map_err(fail)?;
    for w in warnings {
        eprintln!("{}: {}", text::MSG_WARNING, file_warning(w));
    }
    open_key(m, &key)
}

/// Unlock an already loaded key file with its passphrase.
pub(super) fn open_key(m: &ArgMatches, key: &KeyFile) -> CliResult<UnlockedKey> {
    let stdin = m.get_flag("passphrase-stdin");
    let pass = read_passphrase_as(stdin, false, text::PROMPT_KEY_PASSPHRASE)?;
    key.unlock(&pass).map_err(|e| Failure::from_error(&e))
}
