//! Commands that no longer exist: a clear message with the last release that had them.

use clap::error::{ContextKind, ContextValue, Error, ErrorKind};

/// Removed command and the last release that contains it.
const REMOVED: &[(&str, &str)] = &[("serve", "v0.2.0-beta.1")];

/// Message if parsing failed because of a removed command. Clap stops at the unknown command, so
/// its former options (even `--help`) do not hide the message.
pub fn message(error: &Error) -> Option<String> {
    if error.kind() != ErrorKind::InvalidSubcommand {
        return None;
    }
    let Some(ContextValue::String(name)) = error.get(ContextKind::InvalidSubcommand) else {
        return None;
    };
    let (_, last) = REMOVED.iter().find(|(command, _)| command == name)?;
    Some(format!(
        "`pqkeep {name}` has been removed; the last version with this command is {last} \
         (https://github.com/SpecterAoD/pqkeep/releases/tag/{last})"
    ))
}
