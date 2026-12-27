//! Fallback without `memfd_secret` (#480): if the (per-user) quota is taken PQKeep refuses; only with
//! `--allow-without-secretmem` it continues with locked memory (`mlock`) and warns.
// Tests may use unwrap/expect.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::Write;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Duration;

use secretrun::Limits;

/// Quota held by the test; as an `mlock` limit it is enough for the child's Argon2id (256 MiB).
const HELD_KIB: usize = 280 * 1024;
const LIMIT: usize = HELD_KIB * 1024;

const PAUSE: Duration = Duration::from_millis(10);
static HOLDING: AtomicBool = AtomicBool::new(false);
static DONE: AtomicBool = AtomicBool::new(false);

fn keygen(dir: &std::path::Path, pass: &str, extra: &[&str]) -> Output {
    let mut child = Command::new("prlimit")
        .arg(format!("--memlock={LIMIT}:{LIMIT}"))
        .arg(env!("CARGO_BIN_EXE_pqkeep"))
        .args(extra)
        .args(["age", "keygen", "--name", "x", "--out", "k.key.json"])
        .arg("--passphrase-stdin")
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{pass}\n").as_bytes());
    child.wait_with_output().unwrap()
}

#[test]
fn the_fallback_is_refused_by_default_and_warns_when_allowed() {
    let dir = tempfile::tempdir().unwrap();
    let pass = common::random_passphrase();
    let pass = pass.as_ref().expose_str();

    // The holder takes the quota in its own thread.
    let holder = std::thread::spawn(|| {
        secretrun::run(Limits::kib(64, HELD_KIB), (), |()| {
            HOLDING.store(true, SeqCst);
            while !DONE.load(SeqCst) {
                std::thread::sleep(PAUSE);
            }
        })
        .is_ok()
    });
    while !HOLDING.load(SeqCst) {
        assert!(
            !holder.is_finished(),
            "holder could not take the quota (memlock limit too low for this test)"
        );
        std::thread::sleep(PAUSE);
    }

    let refused = keygen(dir.path(), pass, &[]);
    let refused_err = String::from_utf8_lossy(&refused.stderr).into_owned();
    let names = common::dir_names(dir.path());
    let allowed = keygen(dir.path(), pass, &["--allow-without-secretmem"]);
    let allowed_err = String::from_utf8_lossy(&allowed.stderr).into_owned();
    DONE.store(true, SeqCst);
    assert!(holder.join().unwrap());

    assert_eq!(refused.status.code(), Some(1), "{refused_err}");
    assert!(
        refused_err.contains("--allow-without-secretmem") && refused_err.contains("LimitMEMLOCK"),
        "{refused_err}"
    );
    assert!(names.is_empty(), "refusal left files behind: {names:?}");
    assert_eq!(allowed.status.code(), Some(0), "{allowed_err}");
    assert!(
        allowed_err.contains("WARNING: --allow-without-secretmem"),
        "{allowed_err}"
    );
    assert_eq!(common::dir_names(dir.path()), ["k.key.json"]);
}
