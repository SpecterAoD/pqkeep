//! Bounded, zeroized rekey input; no passphrase arguments/environment.
use std::io::Read;

use clap::ArgMatches;
use pqkeep::crypto::SecretBytes;
use pqkeep::passphrase::Passphrase;
use pqkeep::security::StrongPassphrase;

use super::io::{self, CliResult, Failure, code};
use super::{rekey_text, text, validate};

const MAX_LINE: usize = 4096;

pub(super) fn read(m: &ArgMatches) -> CliResult<(Passphrase, StrongPassphrase)> {
    let (old, new) = if m.get_flag("passphrase-stdin") {
        stdin()?
    } else {
        (
            io::read_passphrase_as(false, false, text::PROMPT_KEY_PASSPHRASE)?,
            io::read_passphrase(false, true)?,
        )
    };
    let new = validate::strong(m, new)?;
    Ok((old, new))
}

fn stdin() -> CliResult<(Passphrase, Passphrase)> {
    let mut reader =
        super::secret_input::stdin_file().map_err(|e| Failure::from_error(&e.into()))?;
    let mut extra = SecretBytes::zeroed(1).map_err(|e| Failure::from_error(&e.into()))?;
    let old = line(&mut reader)?;
    let new = line(&mut reader)?;
    let confirm = line(&mut reader)?;
    if new.expose() != confirm.expose() {
        return Err(Failure::new(code::USAGE, text::PROMPT_MISMATCH));
    }
    if reader
        .read(extra.expose_mut())
        .map_err(|e| Failure::from_error(&e.into()))?
        != 0
    {
        return Err(invalid());
    }
    let pass = |bytes: &[u8]| {
        let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
        Passphrase::new(text).map_err(|e| Failure::from_error(&e))
    };
    Ok((pass(old.expose())?, pass(new.expose())?))
}

fn invalid() -> Failure {
    Failure::new(code::USAGE, rekey_text::INPUT)
}

fn line(reader: &mut impl Read) -> CliResult<SecretBytes> {
    // Fixed lock before the first byte, no read-ahead or reallocation.
    let mut bytes =
        SecretBytes::zeroed(MAX_LINE + 1).map_err(|e| Failure::from_error(&e.into()))?;
    let mut len = 0;
    loop {
        match reader.read(&mut bytes.expose_mut()[len..=len]) {
            Ok(0) => return Err(invalid()),
            Ok(_) => {
                len += 1;
                if len > MAX_LINE {
                    return Err(invalid());
                }
                if bytes.expose()[len - 1] == b'\n' {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Failure::from_error(&e.into())),
        }
    }
    len -= 1;
    if len > 0 && bytes.expose()[len - 1] == b'\r' {
        len -= 1;
    }
    if bytes.expose()[..len].contains(&b'\r') {
        return Err(invalid());
    }
    bytes.truncate(len);
    Ok(bytes)
}

#[cfg(test)]
#[path = "rekey_input_tests.rs"]
mod tests;
