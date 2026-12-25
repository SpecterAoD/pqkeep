//! Entry point of the `pqkeep` binary (CLI).

#![forbid(unsafe_code)]

mod cli;

use std::process::ExitCode;

// The library never installs an allocator; without this one every secret operation fails with
// `Error::AllocatorMissing`.
#[global_allocator]
static ALLOCATOR: secretrun::secret_heap::SecretAlloc =
    secretrun::secret_heap::SecretAlloc::system();

fn main() -> ExitCode {
    cli::run()
}
