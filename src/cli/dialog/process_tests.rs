#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::output;
use std::io::{self, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const ENTRY: &str = "cli::dialog::process::tests::output_entry";

fn command(entry: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            entry,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .stdin(Stdio::piped())
        .stderr(Stdio::null());
    command
}

#[test]
#[ignore = "Own output subprocess; executed by lifecycle parent tests"]
fn output_entry() {
    let mut out = std::io::stdout().lock();
    out.write_all(b"  public fixture with spaces  \n").unwrap();
    // DE: Mehr als eine Pipe-Kapazitaet; der Leser muss gleichzeitig laufen.
    // EN: More than one pipe capacity; the reader must run concurrently.
    for _ in 0..128 {
        out.write_all(&[b'Q'; 1024]).unwrap();
    }
    out.flush().unwrap();
    std::process::exit(0);
}

#[test]
fn actual_dialog_output_drains_full_pipe_and_preserves_spaces() {
    let (status, text) = output(command(ENTRY), Duration::from_secs(30)).unwrap();
    assert!(status.success());
    assert!(text.contains("  public fixture with spaces  \n"));
    assert_eq!(
        text.bytes().filter(|byte| *byte == b'Q').count(),
        128 * 1024
    );
}

#[test]
fn actual_dialog_timeout_cleans_child_and_output_reader() {
    let entry = "cli::owned_child::tests::child_entry";
    let started = Instant::now();
    let error = output(command(entry), Duration::from_millis(100)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(30));
}

#[test]
fn actual_dialog_spawn_error_is_preserved() {
    let root = tempfile::tempdir().unwrap();
    let error = output(
        Command::new(root.path().join("absent-helper")),
        Duration::from_secs(1),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
}
