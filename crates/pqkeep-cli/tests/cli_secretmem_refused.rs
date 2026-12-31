//! A container profile (seccomp) that refuses `memfd_secret` (#635): PQKeep stops and names this reason, not
//! the memlock limit.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch};
use std::{
    collections::BTreeMap,
    io::Write,
    os::unix::process::CommandExt,
    process::{Command, Stdio},
};

/// Docker answers a call outside its profile with EPERM, a kernel without secret memory with ENOSYS.
const ERRNOS: [i32; 2] = [libc::EPERM, libc::ENOSYS];

fn refuse_memfd_secret(errno: i32) {
    let program = BpfProgram::try_from(
        SeccompFilter::new(
            BTreeMap::from([(libc::SYS_memfd_secret, vec![])]),
            SeccompAction::Allow,
            SeccompAction::Errno(u32::try_from(errno).unwrap()),
            TargetArch::try_from(std::env::consts::ARCH).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    seccompiler::apply_filter(&program).unwrap();
}

#[test]
fn a_refused_call_is_named_instead_of_the_memlock_limit() {
    for errno in ERRNOS {
        let dir = tempfile::tempdir().unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "refused_entry", "--ignored"])
            .env("PQKEEP_TEST_ERRNO", errno.to_string())
            .current_dir(dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let line = format!("{}\n", common::random_passphrase().as_ref().expose_str());
        let _ = child.stdin.take().unwrap().write_all(line.as_bytes());
        let out = child.wait_with_output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{errno}: {err}");
        assert!(
            err.contains("refuses memfd_secret") && err.contains("--allow-without-secretmem"),
            "{errno}: {err}"
        );
        assert!(!err.contains("raise the memlock limit"), "{errno}: {err}");
        assert_eq!(common::dir_names(dir.path()), [] as [String; 0]);
    }
}

#[test]
#[ignore = "entry of the child process only"]
fn refused_entry() {
    refuse_memfd_secret(std::env::var("PQKEEP_TEST_ERRNO").unwrap().parse().unwrap());
    let error = Command::new(env!("CARGO_BIN_EXE_pqkeep"))
        .args(["age", "keygen", "--name", "x", "--out", "k.key.json"])
        .arg("--passphrase-stdin")
        .exec();
    eprintln!("exec failed: {}", error.kind());
    std::process::exit(90);
}
