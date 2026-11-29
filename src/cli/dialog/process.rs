//! DE: Begrenzte eigene Dialogprozesse; keine verlassenen Kinder oder Lesethreads.
//! EN: Bounded own dialog processes; no abandoned children or reader threads.

use std::io;
use std::process::{Command, ExitStatus, Stdio};
use std::time::Duration;

use crate::cli::child_worker::capture;
use crate::cli::owned_child::OwnedChild;

pub(super) fn output(mut command: Command, limit: Duration) -> io::Result<(ExitStatus, String)> {
    let mut child = OwnedChild::new(command.stdout(Stdio::piped()).spawn()?);
    let output = capture(child.stdout.take())?;
    let status = child.wait_for(limit)?;
    Ok((status, output.finish()?))
}

#[cfg(windows)]
pub(super) fn status(mut command: Command, limit: Duration) -> io::Result<ExitStatus> {
    OwnedChild::new(command.spawn()?).wait_for(limit)
}

#[cfg(test)]
#[path = "process_tests.rs"]
mod tests;
