//! DE: #149: Ein laufender, gehärteter `pqkeep` darf von einem anderen Prozess desselben Kontos weder
//! gelesen noch debuggt werden (Linux `PR_SET_DUMPABLE=0`, Windows Prozess-/Thread-Zugriffsliste). Der
//! Kindprozess wartet auf seine Passphrase; Positivkontrolle ist ein ungehärteter Prozess.
//! EN: #149: a running, hardened `pqkeep` must not be readable or debuggable by another process of the
//! same account (Linux `PR_SET_DUMPABLE=0`, Windows process/thread access list). The child waits for its
//! passphrase; the positive control is an unhardened process.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// DE: Startet `pqkeep generate`, das auf die Passphrase auf stdin wartet (Härtung läuft beim Start).
/// EN: Starts `pqkeep generate` waiting for the passphrase on stdin (hardening runs at startup).
fn waiting_pqkeep(dir: &std::path::Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_pqkeep"))
        .args([
            "--lang",
            "en",
            "generate",
            "-a",
            "ml-kem-768",
            "-n",
            "Probe",
        ])
        .args(["-o", "probe.key.json", "--passphrase-stdin"])
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

/// DE: Wartet, bis `exposed` leer ist (Härtung angekommen), höchstens 20 s; liefert den letzten Stand.
/// EN: Waits until `exposed` is empty (hardening in place), at most 20 s; returns the last state.
fn settle(mut exposed: impl FnMut() -> Vec<&'static str>) -> Vec<&'static str> {
    let start = Instant::now();
    loop {
        let found = exposed();
        if found.is_empty() || start.elapsed() > Duration::from_secs(20) {
            return found;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn stop(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(windows)]
fn exposed(pid: u32) -> Vec<&'static str> {
    pqkeep_platform::process_probe::granted(pid).expect("probe measurement")
}

#[cfg(target_os = "linux")]
fn exposed(pid: u32) -> Vec<&'static str> {
    // DE: `/proc/<pid>/mem` verlangt dieselbe Prüfung wie ptrace (PTRACE_MODE_ATTACH).
    // EN: `/proc/<pid>/mem` requires the same check as ptrace (PTRACE_MODE_ATTACH).
    let opened = std::fs::File::open(format!("/proc/{pid}/mem"));
    if matches!(&opened, Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied) {
        return Vec::new();
    }
    // DE: Jeder andere Fehler ist ein Messfehler. EN: Any other error is a measurement error.
    opened.expect("probe measurement");
    vec!["proc_mem"]
}

#[test]
fn unhardened_process_is_exposed_positive_control() {
    #[cfg(windows)]
    let child = Command::new("ping")
        .args(["-n", "30", "127.0.0.1"])
        .stdout(Stdio::null())
        .spawn();
    #[cfg(target_os = "linux")]
    let child = Command::new("sleep").arg("30").spawn();
    let child = child.unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let found = exposed(child.id());
    stop(child);
    assert!(!found.is_empty(), "probe must see an unhardened process");
}

#[test]
fn hardened_pqkeep_is_not_readable_by_the_same_account() {
    let dir = tempfile::tempdir().unwrap();
    let child = waiting_pqkeep(dir.path());
    let pid = child.id();
    let found = settle(|| exposed(pid));
    stop(child);
    assert!(
        found.is_empty(),
        "same-account process can open pqkeep with {found:?}"
    );
}
