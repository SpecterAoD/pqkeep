//! DE: Einstiegspunkt des Binaries `pqkeep` (CLI und, mit Feature `api`, `pqkeep serve`).
//! EN: Entry point of the `pqkeep` binary (CLI and, with feature `api`, `pqkeep serve`).

#![forbid(unsafe_code)]

// DE: Ohne Allokator würde jede AEAD-Operation scheitern (#386); lieber gar nicht bauen.
// EN: Without the allocator every AEAD operation would fail (#386); better not build at all.
#[cfg(not(feature = "secret-alloc"))]
compile_error!(
    "pqkeep needs feature `secret-alloc` (e.g. --no-default-features --features secret-alloc)"
);

mod cli;

use std::process::ExitCode;

fn main() -> ExitCode {
    cli::run()
}
