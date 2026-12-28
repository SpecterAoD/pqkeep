//! CLI input/output: passphrase hidden or from stdin (never argument/
//! environment variable), confirmations, exit codes, error messages.

use std::io::IsTerminal;
use std::path::Path;
use std::process::ExitCode;

use dialoguer::Confirm;
use pqkeep_cli::Error;
use pqkeep_cli::envelope::FileWarning;
use pqkeep_cli::passphrase::Passphrase;
use zeroize::Zeroize;

use super::text;

pub(super) fn confirmation_error() -> String {
    format!("{}: {}", text::MSG_ERROR, text::PROMPT_MISMATCH)
}

/// Exit codes (see help).
pub mod code {
    /// Success.
    pub const OK: u8 = 0;
    /// Error.
    pub const ERROR: u8 = 1;
    /// Usage error.
    pub const USAGE: u8 = 2;
    /// Decryption failed.
    pub const DECRYPT: u8 = 3;
    /// Passphrase too weak.
    pub const WEAK: u8 = 4;
    /// Target exists.
    pub const EXISTS: u8 = 5;
    /// Signature invalid (`verify`).
    pub const INVALID: u8 = 7;
    /// Target without effective private permissions.
    pub const UNPROTECTED_TARGET: u8 = 8;
}

/// CLI error with exit code.
pub struct Failure {
    pub code: u8,
    pub message: String,
}

impl Failure {
    pub fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// From a library error.
    pub fn from_error(err: &Error) -> Self {
        use std::io::ErrorKind;
        let code = match err {
            Error::Decrypt => code::DECRYPT,
            Error::WeakPassphrase => code::WEAK,
            Error::InvalidSignature => code::INVALID,
            Error::InvalidInput {
                field: "readable_by_others",
            } => code::UNPROTECTED_TARGET,
            Error::Io(ErrorKind::AlreadyExists) => code::EXISTS,
            Error::InvalidInput { field } if super::pgp_messages::invalid_signature(field) => {
                code::INVALID
            }
            _ => code::ERROR,
        };
        let text = match err {
            Error::Io(ErrorKind::AlreadyExists) => {
                "target already exists, nothing overwritten – choose another target with -o/--out"
                    .to_owned()
            }
            Error::MemoryLock => super::memlock_hint::message(),
            Error::Io(ErrorKind::NotFound) => "file or directory not found".to_owned(),
            Error::Io(ErrorKind::PermissionDenied) => "permission denied".to_owned(),
            Error::Io(kind) => format!("I/O error ({kind})"),
            Error::InvalidInput { field } => super::rekey_cmd::message(field)
                .or_else(|| super::pgp_messages::message(field))
                .or_else(|| source_message(field))
                .map_or_else(|| err.to_string(), str::to_owned),
            other => other.to_string(),
        };
        Self::new(code, text)
    }
}

/// Messages about sources and targets that are changed, shared or readable by others (#338).
fn source_message(field: &str) -> Option<&'static str> {
    match field {
        "source_changed" => Some(
            "a source changed while reading (e.g. swapped for a symlink) – aborted, nothing written",
        ),
        "source" => Some("the source is not a regular file but e.g. a named pipe or a device"),
        "shared_directory" => Some(
            "the target directory is writable by other accounts; PQKeep cannot safely write or replace this file there – nothing written, please choose a directory of your own; mount removable media with umask=077, on ntfs3 use a private subdirectory (mkdir -m 700) (#338)",
        ),
        "readable_by_others" => Some(
            "other accounts could read the output at the target (e.g. a FAT medium with fmask/dmask 022) – this output was not written; choose a private directory, umask=077, or explicitly pass --allow-unprotected-target",
        ),
        _ => None,
    }
}

pub type CliResult<T = ()> = Result<T, Failure>;

/// Reads a passphrase (hidden or stdin); `confirm` asks twice.
pub fn read_passphrase(from_stdin: bool, confirm: bool) -> CliResult<Passphrase> {
    let prompt = if confirm {
        text::PROMPT_NEW_PASSPHRASE
    } else {
        text::PROMPT_PASSPHRASE
    };
    read_passphrase_as(from_stdin, confirm, prompt)
}

/// Like [`read_passphrase`] with own prompt.
pub fn read_passphrase_as(
    from_stdin: bool,
    confirm: bool,
    prompt_text: &str,
) -> CliResult<Passphrase> {
    if let Some(result) = super::unattended::read_pass_file(from_stdin) {
        return result;
    }
    if from_stdin {
        let bytes = super::secret_input::stdin_line()?;
        super::secret_input::passphrase(&bytes)
    } else {
        if super::unattended::batch() {
            return Err(super::unattended::batch_failure());
        }
        if !std::io::stdin().is_terminal() {
            return Err(Failure::new(code::USAGE, text::MSG_NO_TTY));
        }
        super::terminal_secret::password(prompt_text, confirm)
    }
}

/// Decides whether an existing target may be replaced.
pub fn allow_overwrite(path: &Path, force: bool, yes: bool) -> CliResult<bool> {
    if !path.exists() || !force {
        return Ok(false);
    }
    if yes {
        return Ok(true);
    }
    if super::unattended::batch() {
        return Err(super::unattended::batch_failure());
    }
    if !std::io::stdin().is_terminal() {
        return Err(Failure::new(code::USAGE, text::MSG_NO_TTY));
    }
    let ok = Confirm::new()
        .with_prompt(text::PROMPT_OVERWRITE)
        .default(false)
        .interact()
        .map_err(|_| Failure::new(code::ERROR, text::MSG_ABORTED))?;
    if ok {
        Ok(true)
    } else {
        Err(Failure::new(code::EXISTS, text::MSG_ABORTED))
    }
}

/// Fingerprint readable in groups of four.
pub fn fingerprint(hex: &str) -> String {
    let mut out = String::with_capacity(hex.len() + hex.len() / 4);
    for (i, c) in hex.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// Exits with code; error message on stderr.
pub fn finish(result: CliResult) -> ExitCode {
    match result {
        Ok(()) => ExitCode::from(code::OK),
        Err(mut f) => {
            // Empty message = details have already been printed.
            if !f.message.is_empty() {
                note!("{}: {}", text::MSG_ERROR, f.message);
            }
            f.message.zeroize();
            ExitCode::from(f.code)
        }
    }
}

/// Text for a warning from loading a key file.
pub(super) fn file_warning(warning: FileWarning) -> String {
    let FileWarning::PermissiveMode { mode } = warning;
    format!("file is readable by others (mode {mode:o}); recommended: chmod 600")
}

#[cfg(test)]
#[path = "io_tests.rs"]
mod io_tests;
