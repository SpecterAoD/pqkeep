//! DE: Bewusste vertrauliche Ausgabe ohne std-LineWriter-Zwischenspeicher.
//! EN: Intentional confidential output without std `LineWriter` staging.

use std::{fs::File, io};

/// Own stdout handle.
/// # Errors
/// DE/EN: Handle-/Sperrfehler / handle or memory-lock errors.
pub fn stdout() -> io::Result<impl io::Write> {
    use std::os::fd::AsFd;
    Ok(File::from(std::io::stdout().as_fd().try_clone_to_owned()?))
}
