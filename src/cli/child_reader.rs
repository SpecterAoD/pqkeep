//! DE: Einziger Pipe-Leser; zwischen Reads Abbruch und Drain-Frist pruefen.
//! EN: Sole pipe reader; check cancellation and drain deadline between reads.

use std::io::{self, Read};
use std::sync::Arc;
use std::time::Duration;

use super::child_worker::Control;

#[cfg(target_os = "linux")]
pub(super) trait Pipe: Read + std::os::fd::AsFd + Send + 'static {}
#[cfg(target_os = "linux")]
impl<T: Read + std::os::fd::AsFd + Send + 'static> Pipe for T {}
#[cfg(windows)]
pub(super) trait Pipe: Read + std::os::windows::io::AsHandle + Send + 'static {}
#[cfg(windows)]
impl<T: Read + std::os::windows::io::AsHandle + Send + 'static> Pipe for T {}
#[cfg(not(any(target_os = "linux", windows)))]
pub(super) trait Pipe: Read + Send + 'static {}
#[cfg(not(any(target_os = "linux", windows)))]
impl<T: Read + Send + 'static> Pipe for T {}

pub(super) struct Reader<R> {
    pipe: R,
    control: Arc<Control>,
}

impl<R: Pipe> Reader<R> {
    pub(super) fn new(pipe: R, control: Arc<Control>) -> Self {
        Self { pipe, control }
    }
}

impl<R: Pipe> Read for Reader<R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        loop {
            self.control.check()?;
            if ready(&self.pipe)? {
                return self.pipe.read(bytes);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[cfg(target_os = "linux")]
fn ready(pipe: &impl Pipe) -> io::Result<bool> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let mut fds = [PollFd::new(pipe, PollFlags::IN)];
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    Ok(poll(&mut fds, Some(&timeout))? != 0)
}

#[cfg(windows)]
fn ready(pipe: &impl Pipe) -> io::Result<bool> {
    pqkeep_platform::pipe_read_ready(pipe.as_handle())
}

// DE: Historischer Backendpfad ohne neue Bereitschaftsgarantie.
// EN: Legacy backend without a new readiness guarantee.
#[cfg(not(any(target_os = "linux", windows)))]
fn ready(_pipe: &impl Pipe) -> io::Result<bool> {
    Ok(true)
}
