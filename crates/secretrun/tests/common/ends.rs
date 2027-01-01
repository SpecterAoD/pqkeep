//! How a child process ended, on every system.

// Not every test program uses everything.
#![allow(dead_code, clippy::unwrap_used)]

use std::io::Read;
use std::process::{Child, ExitStatus, Output};
use std::thread::JoinHandle;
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

/// Reads a pipe to its end on a thread of its own.
fn drained(pipe: Option<impl Read + Send + 'static>) -> JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut output = Vec::new();
        if let Some(mut pipe) = pipe {
            pipe.read_to_end(&mut output).unwrap();
        }
        output
    })
}

/// Waits for the end and ends a child that hangs, which then counts as [`None`]. Reads the output meanwhile, because a
/// full pipe would keep the child from ending.
pub fn finish(mut child: Child) -> Output {
    let (stdout, stderr) = (drained(child.stdout.take()), drained(child.stderr.take()));
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(120) {
            child.kill().unwrap();
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Output {
        status: child.wait().unwrap(),
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    }
}
