//! Bounded password input directly into pre-locked storage.

use std::fs::File;
use std::io::Read;

use pqkeep_cli::crypto::{SecretBytes, guarded};
use pqkeep_cli::passphrase::{INPUT_LIMIT_CHARS, Passphrase};
use pqkeep_cli::{Error, Result};

use super::io::{CliResult, Failure};

pub(super) fn stdin_file() -> std::io::Result<File> {
    use std::os::fd::AsFd;
    Ok(File::from(std::io::stdin().as_fd().try_clone_to_owned()?))
}

// Intentional disclosure directly to the OS, without stdout staging.
pub(super) fn stdout_file() -> std::io::Result<File> {
    pqkeep_cli::security::output::stdout()
}

pub(super) fn read_line(reader: &mut impl Read, limit: usize) -> Result<SecretBytes> {
    let mut out = guarded::zeroed(limit + 1)?;
    let mut len = 0;
    loop {
        match reader.read(&mut out.expose_mut()[len..=len]) {
            Ok(0) => break,
            Ok(_) if out.expose()[len] == b'\n' => break,
            Ok(_) => {
                len += 1;
                if len > limit {
                    return Err(Error::InvalidInput {
                        field: "passphrase",
                    });
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    while len > 0 && out.expose()[len - 1] == b'\r' {
        len -= 1;
    }
    out.truncate(len);
    Ok(out)
}

pub(super) fn stdin_line() -> CliResult<SecretBytes> {
    let result = stdin_file()
        .map_err(Error::from)
        .and_then(|mut file| read_line(&mut file, INPUT_LIMIT_CHARS * 4));
    result.map_err(|e| Failure::from_error(&e))
}

pub(super) fn passphrase(bytes: &SecretBytes) -> CliResult<Passphrase> {
    let text = std::str::from_utf8(bytes.expose()).map_err(|_| {
        Failure::from_error(&Error::InvalidInput {
            field: "passphrase",
        })
    })?;
    Passphrase::new(text).map_err(|e| Failure::from_error(&e))
}

#[cfg(test)]
#[path = "secret_input_tests.rs"]
mod secret_input_tests;
