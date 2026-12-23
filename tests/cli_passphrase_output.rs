//! `pqkeep passphrase` hands the generated passphrase directly to the kernel, without a copy in the
//! unlocked stdout buffer of std, and reports write errors instead of panicking.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;
use std::process::{Command, Stdio};
use std::time::Duration;

fn command(stdout: Stdio) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pqkeep"));
    command
        .args(["passphrase", "--length", "32", "--lang", "en"])
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(Stdio::piped());
    command
}

/// A datagram socket keeps every `write` apart. Any staging (std `LineWriter`, `format!`) sends the
/// passphrase and the line break together; the direct path sends them separately.
#[test]
fn passphrase_is_written_without_staging() {
    let (reader, writer) = UnixDatagram::pair().unwrap();
    reader
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let output = command(Stdio::from(OwnedFd::from(writer)))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut buffer = [0u8; 256];
    let first = reader.recv(&mut buffer).unwrap();
    assert_eq!(first, 32, "passphrase and line break were staged together");
    assert!(!buffer[..first].contains(&b'\n'));
    let second = reader.recv(&mut buffer).unwrap();
    assert_eq!(&buffer[..second], b"\n");
}

/// `/dev/full` refuses every write: an ordinary error, no panic (exit code 101).
#[test]
fn write_error_is_reported() {
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let output = command(Stdio::from(full)).output().unwrap();
    let message = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert_ne!(output.status.code(), Some(101), "{message}");
    assert!(!message.contains("panicked"), "{message}");
}
