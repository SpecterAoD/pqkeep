//! Integrity (#335 G6, #338): `pqkeep age decrypt` is killed with SIGKILL while writing – the target
//! never appears and, thanks to an unnamed temporary file (`O_TMPFILE`), nothing remains in the target
//! directory; decrypting again succeeds.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pqkeep::crypto::{KeyAlgorithm, age_key};
use pqkeep::envelope::{self, Overwrite};

const SIZE: u64 = 256 * 1024 * 1024;

fn temps(dir: &Path) -> Vec<String> {
    common::dir_names(dir)
        .into_iter()
        .filter(|n| n.contains(".tmp-"))
        .collect()
}

const ARGS: [&str; 8] = [
    "age",
    "decrypt",
    "large.age",
    "-k",
    "k.key.json",
    "-o",
    "large.bin",
    "--passphrase-stdin",
];

/// Key and large age file in `d`; returns the passphrase line for stdin.
fn fixture(d: &Path) -> String {
    let (file, pass) = common::key_file(KeyAlgorithm::AgeHybrid);
    envelope::save(&file, &d.join("k.key.json"), Overwrite::No).unwrap();
    let recipient = age_key::recipient(file.public_key()).unwrap();
    let plain = d.join("plain");
    let mut target = std::fs::File::create(&plain).unwrap();
    std::io::copy(&mut std::io::repeat(0x42).take(SIZE), &mut target).unwrap();
    pqkeep::age::age_encrypt_file(&plain, &d.join("large.age"), &[&recipient]).unwrap();
    format!("{}\n", pass.as_ref().expose_str())
}

/// DE: Freie Bytes im Dateisystem von `d`. EN: Free bytes in the file system of `d`.
fn free_bytes(d: &Path) -> u64 {
    let st = rustix::fs::statvfs(d).unwrap();
    st.f_bavail * st.f_frsize
}

/// DE: Schreibt PQKeep schon (mindestens 16 MiB belegt)? PQKeep ist nicht „dumpable“, seine
/// offenen Dateien sind daher nicht einsehbar; eine namenlose Datei belegt aber Platz.
/// EN: Is PQKeep already writing (at least 16 MiB used)? PQKeep is not "dumpable", so its open
/// files are not visible; an unnamed file still uses space.
fn writing(d: &Path, before: u64) -> bool {
    before.saturating_sub(free_bytes(d)) >= 16 * 1024 * 1024
}

/// DE: Startet `decrypt`, wartet, bis die Ausgabe wächst, und beendet per SIGKILL.
/// EN: Starts `decrypt`, waits until the output grows and kills with SIGKILL.
fn start_and_kill(d: &Path, line: &str) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pqkeep"))
        .args(ARGS)
        .current_dir(d)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(line.as_bytes()).unwrap();
    drop(stdin);
    let before = free_bytes(d);
    let start = Instant::now();
    while !writing(d, before) {
        let running = child.try_wait().unwrap().is_none();
        assert!(running, "zu schnell fertig / finished too fast");
        let waited = start.elapsed() < Duration::from_secs(120);
        assert!(waited, "keine Ausgabe / no output");
        std::thread::sleep(Duration::from_millis(2));
    }
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn killed_decrypt_never_publishes_the_target() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let line = fixture(d);
    start_and_kill(d, &line);
    assert!(
        !d.join("large.bin").exists(),
        "Ziel nach Kill / target after kill"
    );
    // ext4/tmpfs/xfs/btrfs support O_TMPFILE: no leftover.
    let left = temps(d);
    assert!(left.is_empty(), "named leftover: {left:?}");
    let (code, _, err) = common::pqkeep(&ARGS, &line, d);
    assert_eq!(code, 0, "{err}");
    assert_eq!(std::fs::metadata(d.join("large.bin")).unwrap().len(), SIZE);
    assert_eq!(temps(d), [] as [String; 0]);
}
