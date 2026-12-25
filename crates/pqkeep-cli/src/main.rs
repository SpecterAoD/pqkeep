//! Entry point of the `pqkeep` binary (CLI).

#![forbid(unsafe_code)]

mod cli;
#[cfg(test)]
#[path = "../../secretrun/tests/common/locked.rs"]
mod locked_memory;

use std::process::ExitCode;

// The library never installs an allocator; without this one every secret operation fails with
// `Error::AllocatorMissing`.
#[global_allocator]
static ALLOCATOR: secretrun::SecretAlloc = secretrun::SecretAlloc::system();

fn main() -> ExitCode {
    cli::run()
}
