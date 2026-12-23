//! Entry point of the `pqkeep` binary (CLI).

#![forbid(unsafe_code)]

// DE: Ohne Allokator würde jede AEAD-Operation scheitern (#386); lieber gar nicht bauen.
// EN: Without the allocator every AEAD operation would fail (#386); better not build at all.
#[cfg(not(feature = "secret-alloc"))]
compile_error!("pqkeep needs feature `secret-alloc` (on by default)");

mod cli;

use std::process::ExitCode;

fn main() -> ExitCode {
    cli::run()
}
