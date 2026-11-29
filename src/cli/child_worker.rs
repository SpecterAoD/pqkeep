//! DE: Eigene Lesethreads auch bei Fehler/Unwind stoppen und einsammeln.
//! EN: Stop and join own reader threads on errors and unwinding as well.

use std::io::{self, Read};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::child_reader::{Pipe, Reader};

pub(super) fn capture(pipe: Option<impl Pipe>) -> io::Result<Worker<String>> {
    Worker::spawn(move |control| {
        let pipe = pipe.ok_or(io::ErrorKind::InvalidInput)?;
        let mut bytes = Vec::new();
        Reader::new(pipe, control).read_to_end(&mut bytes)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    })
}

pub(super) struct Control {
    stop: AtomicBool,
    deadline: Mutex<Option<Instant>>,
}

impl Control {
    pub(super) fn check(&self) -> io::Result<()> {
        if self.stop.load(Ordering::Acquire) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        if self
            .deadline
            .lock()
            .map_err(|_| io::Error::other("reader control"))?
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }
}

pub(super) struct Worker<T> {
    control: Arc<Control>,
    thread: Option<JoinHandle<io::Result<T>>>,
}

impl<T: Send + 'static> Worker<T> {
    pub(super) fn spawn(
        work: impl FnOnce(Arc<Control>) -> io::Result<T> + Send + 'static,
    ) -> io::Result<Self> {
        let control = Arc::new(Control {
            stop: AtomicBool::new(false),
            deadline: Mutex::new(None),
        });
        let worker_control = Arc::clone(&control);
        let thread = thread::Builder::new().spawn(move || work(worker_control))?;
        Ok(Self {
            control,
            thread: Some(thread),
        })
    }

    pub(super) fn finish(mut self) -> io::Result<T> {
        self.finish_with_limit(Duration::from_secs(5))
    }

    pub(super) fn finish_with_limit(&mut self, limit: Duration) -> io::Result<T> {
        *self
            .control
            .deadline
            .lock()
            .map_err(|_| io::Error::other("reader control"))? = Some(Instant::now() + limit);
        self.thread
            .take()
            .ok_or_else(|| io::Error::other("reader finished"))?
            .join()
            .map_err(|_| io::Error::other("reader panicked"))?
    }
}

impl<T> Drop for Worker<T> {
    fn drop(&mut self) {
        self.control.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
#[path = "child_worker_tests.rs"]
mod tests;
