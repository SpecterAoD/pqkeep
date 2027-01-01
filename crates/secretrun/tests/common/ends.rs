//! How a child process ended, on every system.

// Not every test program uses everything.
#![allow(dead_code, clippy::unwrap_used)]

use std::process::{Child, ExitStatus, Output};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Crash {
    /// Forbidden access, also to the guard zone below a stack.
    Access,
    /// The process ended itself.
    Abort,
}

#[cfg(unix)]
pub fn crash(status: ExitStatus) -> Option<Crash> {
    use std::os::unix::process::ExitStatusExt;
    match status.signal() {
        Some(libc::SIGSEGV) => Some(Crash::Access),
        Some(libc::SIGABRT) => Some(Crash::Abort),
        _ => None,
    }
}

#[cfg(windows)]
pub fn crash(status: ExitStatus) -> Option<Crash> {
    use windows_sys::Win32::Foundation::{STATUS_ACCESS_VIOLATION, STATUS_STACK_BUFFER_OVERRUN};
    match status.code() {
        Some(STATUS_ACCESS_VIOLATION) => Some(Crash::Access),
        // What `abort` ends with.
        Some(STATUS_STACK_BUFFER_OVERRUN) => Some(Crash::Abort),
        _ => None,
    }
}

/// Waits for the end and ends a child that hangs, which then counts as [`None`]. Only for short output, because nobody
/// reads it before the end.
pub fn finish(mut child: Child) -> Output {
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(120) {
            child.kill().unwrap();
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    child.wait_with_output().unwrap()
}
