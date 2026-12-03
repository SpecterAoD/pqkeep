//! DE: Integrität (#335 G6, #338): `pqkeep decrypt` wird mitten im Schreiben per SIGKILL beendet –
//! das Ziel erscheint nie, und unter Linux bleibt dank namenloser Temporärdatei (`O_TMPFILE`) kein
//! Rest im Zielordner; erneutes Entschlüsseln gelingt. Wo das Dateisystem keine namenlosen Dateien
//! kann, bleibt ein benannter Rest (0600), der nicht übernommen wird.
//! EN: Integrity (#335 G6, #338): `pqkeep decrypt` is killed with SIGKILL while writing – the target
//! never appears and on Linux, thanks to an unnamed temporary file (`O_TMPFILE`), nothing remains in
//! the target directory; decrypting again succeeds. Where the file system cannot create unnamed
//! files a named leftover (0600) remains and is not adopted.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use pqkeep::crypto::{KemAlgorithm, KeyAlgorithm};
use pqkeep::envelope::{self, Overwrite};
use pqkeep::files::{self, EncryptOptions, Protection};

const SIZE: u64 = 256 * 1024 * 1024;

fn temps(dir: &Path) -> Vec<String> {
    common::dir_names(dir)
        .into_iter()
        .filter(|n| n.contains(".tmp-"))
        .collect()
}

const ARGS: [&str; 7] = [
    "decrypt",
    "gross.pqkf",
    "--key",
    "k.key.json",
    "-o",
    "gross.bin",
    "--passphrase-stdin",
];

/// DE: Schlüssel und großer Strom in `d`; liefert die Passphrase-Zeile für stdin.
/// EN: Key and large stream in `d`; returns the passphrase line for stdin.
fn fixture(d: &Path) -> String {
    let (file, pass) = common::key_file(KeyAlgorithm::Kem(KemAlgorithm::MlKem768));
    envelope::save(&file, &d.join("k.key.json"), Overwrite::No).unwrap();
    let public = file.public_part().unwrap();
    let p = Protection::Recipient(&public);
    let mut source = std::io::repeat(0x42).take(SIZE);
    let enc = d.join("gross.pqkf");
    files::encrypt_stream_to(&mut source, &enc, &p, None, EncryptOptions::default()).unwrap();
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
        !d.join("gross.bin").exists(),
        "Ziel nach Kill / target after kill"
    );
    // DE: Benannter Rest nur ohne O_TMPFILE, dann nur für den Eigentümer lesbar.
    // EN: Named leftover only without O_TMPFILE, then readable by the owner only.
    let left = temps(d);
    // DE: ext4/tmpfs/xfs/btrfs können O_TMPFILE: kein Rest. EN: These support O_TMPFILE: no leftover.
    assert!(left.is_empty(), "benannter Rest / named leftover: {left:?}");
    for t in &left {
        let mode = std::fs::metadata(d.join(t)).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "Rechte / mode");
    }
    let (code, _, err) = common::pqkeep(&ARGS, &line, d);
    assert_eq!(code, 0, "{err}");
    assert_eq!(std::fs::metadata(d.join("gross.bin")).unwrap().len(), SIZE);
    assert_eq!(
        temps(d),
        left,
        "alter Rest übernommen / old leftover adopted"
    );
}
