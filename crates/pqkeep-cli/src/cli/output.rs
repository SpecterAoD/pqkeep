//! Text output that never panics (#508): `println!` and `eprintln!` abort the program when the reader is
//! gone. Errors on stdout become a [`Failure`]; messages on stderr are dropped if nobody can read them.

use std::fmt::Arguments;
use std::io::{self, Write};

use super::io::{CliResult, Failure, code};

/// `println!` returning a [`CliResult`].
macro_rules! out {
    ($($arg:tt)*) => { $crate::cli::output::line(format_args!($($arg)*)) };
}

/// `eprintln!` ignoring write errors.
macro_rules! note {
    ($($arg:tt)*) => { $crate::cli::output::note_line(format_args!($($arg)*)) };
}

/// Result of writing to stdout. A closed pipe ends quietly (`pqkeep man | head`), but not as a success.
pub(super) fn written(result: io::Result<()>) -> CliResult {
    result.map_err(|e| {
        let message = match e.kind() {
            io::ErrorKind::BrokenPipe => String::new(),
            kind => format!("could not write the output ({kind}); files already written are kept"),
        };
        Failure::new(code::ERROR, message)
    })
}

pub(super) fn line(text: Arguments<'_>) -> CliResult {
    written(writeln!(io::stdout(), "{text}"))
}

/// Writes a finished document.
pub(super) fn raw(bytes: &[u8]) -> CliResult {
    let mut out = io::stdout();
    written(out.write_all(bytes).and_then(|()| out.flush()))
}

pub(super) fn note_line(text: Arguments<'_>) {
    let _ = writeln!(io::stderr(), "{text}");
}
