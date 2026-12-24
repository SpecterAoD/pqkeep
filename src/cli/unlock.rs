//! Loading and unlocking a key container.

use std::path::Path;

use clap::ArgMatches;
use pqkeep::envelope::{self, KeyFile, UnlockedKey};
use pqkeep::security::Lang;

use super::io::{CliResult, Failure, file_warning, read_passphrase_as};
use super::text::Texts;

/// Load a key file (print warnings) and unlock it with its passphrase.
pub(super) fn load_key(
    t: &Texts,
    lang: Lang,
    m: &ArgMatches,
    path: &Path,
) -> CliResult<UnlockedKey> {
    let fail = |e: pqkeep::Error| Failure::from_error(&e, lang);
    let (key, warnings) = envelope::load(path, &pqkeep::KEY_ALGORITHMS).map_err(fail)?;
    for w in warnings {
        eprintln!("{}: {}", t.msg_warning, file_warning(w, lang));
    }
    open_key(t, lang, m, &key)
}

/// Unlock an already loaded key file with its passphrase.
pub(super) fn open_key(
    t: &Texts,
    lang: Lang,
    m: &ArgMatches,
    key: &KeyFile,
) -> CliResult<UnlockedKey> {
    let stdin = m.get_flag("passphrase-stdin");
    let pass = read_passphrase_as(t, lang, stdin, false, t.prompt_key_passphrase)?;
    key.unlock(&pass).map_err(|e| Failure::from_error(&e, lang))
}
