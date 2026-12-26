//! Text output that never panics (#508): `println!` and `eprintln!` abort the program when the reader is
//! gone. Errors on stdout become a [`Failure`]; messages on stderr are dropped if nobody can read them.
//! Names and paths go through [`visible`] or [`visible_json`] first.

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

/// Control characters, and characters that are invisible or change the writing direction: they could fake
/// output lines, drive the terminal or make two names look the same (#287, #366).
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

/// Text from a file or the command line for people: hidden characters appear as `\u{…}`.
pub(super) fn visible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if hidden(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// Finished JSON on one line with hidden characters as `\uXXXX`; the values stay the same.
pub(super) fn visible_json(json: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if hidden(c) {
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub(super) fn note_line(text: Arguments<'_>) {
    let _ = writeln!(io::stderr(), "{text}");
}

#[cfg(test)]
#[path = "output_tests.rs"]
mod tests;
