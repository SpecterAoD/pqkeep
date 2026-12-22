//! DE: Rückfall ohne `memfd_secret` (#480): Ist das Kontingent (je Benutzer) belegt, bricht PQKeep ab; nur mit
//! `--allow-without-secretmem` läuft es mit gesperrtem Speicher (`mlock`) weiter und warnt.
//! EN: Fallback without `memfd_secret` (#480): if the (per-user) quota is taken PQKeep refuses; only with
//! `--allow-without-secretmem` it continues with locked memory (`mlock`) and warns.
#![cfg(target_os = "linux")]
// DE: Tests dürfen unwrap/expect nutzen. EN: Tests may use unwrap/expect.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::Write;
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;

/// DE/EN: Vom Test belegtes Kontingent; reicht dem Kind als `mlock`-Limit für Argon2id (256 MiB).
/// Quota held by the test; as an `mlock` limit it is enough for the child's Argon2id (256 MiB).
const HELD_KIB: usize = 280 * 1024;
const LIMIT: usize = HELD_KIB * 1024;

fn encrypt(dir: &std::path::Path, pass: &str, extra: &[&str]) -> Output {
    let mut child = Command::new("prlimit")
        .arg(format!("--memlock={LIMIT}:{LIMIT}"))
        .arg(env!("CARGO_BIN_EXE_pqkeep"))
        .args(["--lang", "en"])
        .args(extra)
        .args(["encrypt", "--passphrase-stdin", "--", "a.txt"])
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
    std::fs::write(dir.path().join("a.txt"), b"x").unwrap();
    let pass = common::random_passphrase();
    let pass = pass.as_ref().expose_str();

    // DE: Der Halter belegt das Kontingent in einem eigenen Thread. EN: The holder takes the quota in its own thread.
    let (ready, wait_ready) = mpsc::sync_channel::<()>(1);
    let (done, wait_done) = mpsc::sync_channel::<()>(1);
    let holder = std::thread::spawn(move || {
        pqkeep_platform::secret_heap::scope(HELD_KIB, move || {
            // DE/EN: Kanalspeicher darf nicht im Bereich liegen / channel memory must not live in the region.
            pqkeep_platform::secret_heap::outside(move || {
                ready.send(()).unwrap();
                let _ = wait_done.recv();
            });
        })
        .is_ok()
    });
    wait_ready
        .recv()
        .expect("holder could not take the quota (memlock limit too low for this test)");

    let refused = encrypt(dir.path(), pass, &[]);
    let refused_err = String::from_utf8_lossy(&refused.stderr).into_owned();
    let names = common::dir_names(dir.path());
    let allowed = encrypt(dir.path(), pass, &["--allow-without-secretmem"]);
    let allowed_err = String::from_utf8_lossy(&allowed.stderr).into_owned();
    done.send(()).unwrap();
    assert!(holder.join().unwrap());

    assert_eq!(refused.status.code(), Some(1), "{refused_err}");
    assert!(
        refused_err.contains("--allow-without-secretmem") && refused_err.contains("LimitMEMLOCK"),
        "{refused_err}"
    );
    assert_eq!(names, vec!["a.txt"], "refusal left files behind");
    assert_eq!(allowed.status.code(), Some(0), "{allowed_err}");
    assert!(
        allowed_err.contains("WARNING: --allow-without-secretmem"),
        "{allowed_err}"
    );
    assert_eq!(common::dir_names(dir.path()).len(), 2, "no output written");
}
