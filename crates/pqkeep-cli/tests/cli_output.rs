//! Arguments that are not UTF-8 and output that cannot be written end with a documented exit code,
//! never with an abort (#508).

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::{Command, Stdio};

const PRINTING: [&[&str]; 9] = [
    &["help"],
    &["help", "files"],
    &["--help"],
    &["--version"],
    &["completions", "bash"],
    &["man"],
    &["passphrase"],
    &["inspect", "key.json"],
    &["inspect", "key.json", "--json"],
];

fn command(cwd: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pqkeep"));
    cmd.current_dir(cwd).stdin(Stdio::null());
    cmd
}

/// Directory with the key file `key.json`; also returns its passphrase.
fn with_key() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let (file, pass) = common::key_file(pqkeep_cli::AGE_HYBRID);
    let overwrite = pqkeep_cli::envelope::Overwrite::No;
    pqkeep_cli::envelope::save(&file, &dir.path().join("key.json"), overwrite).unwrap();
    (dir, pass.as_ref().expose_str().to_owned())
}

/// Write end of a pipe nobody reads any more.
fn closed_pipe() -> Stdio {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    writer.into()
}

fn full() -> Stdio {
    let file = OpenOptions::new().write(true).open("/dev/full").unwrap();
    file.into()
}

#[test]
fn non_utf8_text_argument_is_a_usage_error() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        &[OsStr::from_bytes(b"\xff")][..],
        &[OsStr::new("help"), OsStr::from_bytes(b"\xff")],
        &[OsStr::from_bytes(b"--\xff")],
    ] {
        let out = command(dir.path()).args(args).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {err}");
        assert!(!err.contains("panicked"), "{err}");
    }
}

#[test]
fn non_utf8_file_names_work() {
    let (dir, _) = with_key();
    let name = OsStr::from_bytes(b"key-\xff.json");
    std::fs::rename(dir.path().join("key.json"), dir.path().join(name)).unwrap();
    for extra in [&[][..], &["--json"]] {
        let mut cmd = command(dir.path());
        let out = cmd.arg("inspect").arg(name).args(extra).output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{extra:?}");
        assert!(String::from_utf8_lossy(&out.stdout).contains("Test User"));
    }
}

#[test]
fn closed_stdout_ends_quietly() {
    let (dir, _) = with_key();
    for args in PRINTING {
        let mut cmd = command(dir.path());
        let out = cmd.args(args).stdout(closed_pipe()).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {err}");
        assert_eq!(err, "", "{args:?}");
    }
}

#[test]
fn full_stdout_is_reported() {
    let (dir, _) = with_key();
    for args in PRINTING {
        let mut cmd = command(dir.path());
        let out = cmd.args(args).stdout(full()).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {err}");
        assert!(
            err.contains("could not write the output"),
            "{args:?}: {err}"
        );
        assert!(!err.contains("panicked"), "{args:?}: {err}");
    }
}

#[test]
fn closed_stderr_does_not_change_the_result() {
    let (dir, pass) = with_key();
    for (args, stdin, code) in [
        (&["passphrase"][..], "", 0),
        (&["inspect", "key.json", "--verbose"], "", 0),
        (&["inspect", "missing.json"], "", 1),
        (&["no-such-command"], "", 2),
        (&["validate", "--passphrase-stdin"], "aaaa", 4),
        (&["validate", "--passphrase-stdin"], pass.as_str(), 0),
    ] {
        let mut child = command(dir.path())
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(closed_pipe())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
        assert_eq!(child.wait().unwrap().code(), Some(code), "{args:?}");
    }
}

#[test]
fn unprinted_result_of_keygen_keeps_the_key() {
    let (dir, pass) = with_key();
    let mut child = command(dir.path())
        .args([
            "age",
            "keygen",
            "--name",
            "n",
            "--out",
            "new.json",
            "--passphrase-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(full())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(pass.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("files already written are kept"), "{err}");
    let new = dir.path().join("new.json");
    assert!(pqkeep_cli::envelope::load(&new, &pqkeep_cli::KEY_ALGORITHMS).is_ok());
}
