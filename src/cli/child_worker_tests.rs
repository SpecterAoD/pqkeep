#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::Worker;
use crate::cli::child_reader::Reader;
use std::io::{self, Read, Write};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

fn start(pipe: std::io::PipeReader) -> Worker<Vec<u8>> {
    Worker::spawn(move |control| {
        let mut bytes = Vec::new();
        Reader::new(pipe, control).read_to_end(&mut bytes)?;
        Ok(bytes)
    })
    .unwrap()
}

#[test]
fn pipe_bytes_and_eof_are_preserved() {
    let (reader, mut writer) = std::io::pipe().unwrap();
    let worker = start(reader);
    let payload = b"line one\n@@done public fixture\n\0\xff";
    writer.write_all(payload).unwrap();
    drop(writer);
    assert_eq!(worker.finish().unwrap(), payload);
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn inherited_writer_cannot_hold_join_open() {
    let (reader, writer) = std::io::pipe().unwrap();
    let mut inherited = writer.try_clone().unwrap();
    let mut worker = start(reader);
    drop(writer);
    let started = Instant::now();
    let error = worker
        .finish_with_limit(Duration::from_millis(30))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(30));
    assert!(inherited.write_all(b"x").is_err());
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn drop_cancels_and_joins_reader_before_returning() {
    let (reader, mut writer) = std::io::pipe().unwrap();
    let finished = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&finished);
    let worker = Worker::spawn(move |control| {
        let result = Reader::new(reader, control).read_to_end(&mut Vec::new());
        observed.store(true, Ordering::Release);
        result
    })
    .unwrap();
    let started = Instant::now();
    drop(worker);
    assert!(started.elapsed() < Duration::from_secs(30));
    assert!(finished.load(Ordering::Acquire));
    assert!(writer.write_all(b"x").is_err());
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn unwind_joins_both_readers_with_live_writer_ends() {
    let (first, mut first_writer) = std::io::pipe().unwrap();
    let (second, mut second_writer) = std::io::pipe().unwrap();
    assert!(
        std::panic::catch_unwind(move || {
            let _first = start(first);
            let _second = start(second);
            std::panic::resume_unwind(Box::new("own reader unwind fixture"));
        })
        .is_err()
    );
    assert!(first_writer.write_all(b"x").is_err());
    assert!(second_writer.write_all(b"x").is_err());
}

struct FailedRead(std::io::PipeReader);

impl Read for FailedRead {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::InvalidData.into())
    }
}

#[cfg(target_os = "linux")]
impl std::os::fd::AsFd for FailedRead {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.0.as_fd()
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsHandle for FailedRead {
    fn as_handle(&self) -> std::os::windows::io::BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

#[test]
fn reader_errors_are_not_successful_empty_output() {
    let (reader, mut writer) = std::io::pipe().unwrap();
    writer.write_all(b"x").unwrap();
    let worker = Worker::spawn(move |control| {
        Reader::new(FailedRead(reader), control).read_to_end(&mut Vec::new())
    })
    .unwrap();
    assert_eq!(
        worker.finish().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn reader_panic_is_an_error() {
    let worker = Worker::<()>::spawn(|_| {
        std::panic::resume_unwind(Box::new("reader panic fixture"));
    })
    .unwrap();
    assert!(worker.finish().is_err());
}
