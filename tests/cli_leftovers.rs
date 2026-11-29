//! DE: Reste abgebrochener Läufe (#338 PR 5): Ohne Terminal nur ein Hinweis (Rest bleibt), ein
//! junger Rest wird nie gemeldet; im Kontextmenü entfernt erst ein „Ja“ im Dialog (Vorauswahl Nein).
//! EN: Leftovers of aborted runs (#338 PR 5): without a terminal only a notice (leftover stays), a
//! young leftover is never reported; in the context menu only a "yes" in the dialog removes
//! (default no).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const OLD: &str = ".bericht.txt.pqkf.tmp-0123456789abcdef";
const YOUNG: &str = ".bericht.txt.pqkf.tmp-fedcba9876543210";

fn pass() -> String {
    common::random_passphrase().as_ref().expose_str().to_owned()
}

/// DE: Alter Rest (eine Stunde) und junger Rest neben dem Ziel. EN: Old (one hour) and young leftover.
fn leftovers(dir: &Path) -> (PathBuf, PathBuf) {
    let (old, young) = (dir.join(OLD), dir.join(YOUNG));
    fs::write(&old, b"klartext-rest").unwrap();
    fs::write(&young, b"laufender Vorgang").unwrap();
    let hour_ago = SystemTime::now() - Duration::from_secs(3600);
    File::options()
        .write(true)
        .open(&old)
        .unwrap()
        .set_modified(hour_ago)
        .unwrap();
    (old, young)
}

#[test]
fn without_terminal_only_a_notice_is_shown() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("bericht.txt"), b"Inhalt").unwrap();
    let (old, young) = leftovers(dir.path());
    let p = format!("{}\n", pass());
    let args = [
        "--lang",
        "en",
        "encrypt",
        "bericht.txt",
        "--passphrase-stdin",
    ];
    let (code, _, err) = common::pqkeep(&args, &p, dir.path());
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("leftovers"), "{err}");
    assert!(err.contains(OLD), "{err}");
    assert!(!err.contains(YOUNG), "{err}");
    assert!(old.exists() && young.exists());
}

#[test]
fn original_name_looks_next_to_the_source_name() {
    // DE: Mit `--original-name` heißen Temporärausgaben nach dem Container (Codex-Fund #366).
    // EN: With `--original-name` temporary output is named after the container (Codex finding #366).
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("bericht.txt"), b"Inhalt").unwrap();
    let p = format!("{}\n", pass());
    let enc = [
        "--lang",
        "en",
        "encrypt",
        "bericht.txt",
        "--out",
        "c.pqkf",
        "--passphrase-stdin",
    ];
    assert_eq!(common::pqkeep(&enc, &p, dir.path()).0, 0);
    fs::rename(dir.path().join("bericht.txt"), dir.path().join("alt.txt")).unwrap();
    let old = dir.path().join(".c.pqkf.tmp-0123456789abcdef");
    fs::write(&old, b"klartext-rest").unwrap();
    let hour_ago = SystemTime::now() - Duration::from_secs(3600);
    let file = File::options().write(true).open(&old).unwrap();
    file.set_modified(hour_ago).unwrap();
    let dec = [
        "--lang",
        "en",
        "decrypt",
        "c.pqkf",
        "--original-name",
        "--passphrase-stdin",
    ];
    let (code, _, err) = common::pqkeep(&dec, &p, dir.path());
    assert_eq!(code, 0, "{err}");
    assert!(err.contains(".c.pqkf.tmp-0123456789abcdef"), "{err}");
    assert!(old.exists());
}

#[cfg(target_os = "linux")]
mod dialog {
    use super::*;
    use common::fake_dialog::Env;

    /// DE: Modus, Privatsphäre nein, Signieren nein, Passphrase, Reste-Frage `remove`, Fertig.
    /// EN: Mode, privacy no, sign no, passphrase, leftover question `remove`, done.
    fn encrypt(remove: bool) -> (Env, PathBuf, PathBuf) {
        let e = Env::new("zenity");
        let file = e.work().join("bericht.txt");
        fs::write(&file, b"Inhalt").unwrap();
        let (old, young) = leftovers(e.work());
        let p = pass();
        let answer = &format!("{p}\n{p}\n");
        let reply = i32::from(!remove);
        e.answer(&[
            (0, "0\n"),
            (1, ""),
            (1, ""),
            (0, answer),
            (reply, ""),
            (0, ""),
        ]);
        assert_eq!(e.context("encrypt", &file), 0);
        let calls = e.calls();
        assert_eq!(calls.len(), 6, "{calls:?}");
        assert!(
            calls[4].contains(&"--default-cancel".to_owned()),
            "{calls:?}"
        );
        assert!(calls[4].iter().any(|a| a.contains(OLD)), "{calls:?}");
        assert!(!calls[4].iter().any(|a| a.contains(YOUNG)), "{calls:?}");
        assert!(calls[5].contains(&"--info".to_owned()), "{calls:?}");
        (e, old, young)
    }

    #[test]
    fn yes_removes_only_the_old_leftover() {
        let (_e, old, young) = encrypt(true);
        assert!(!old.exists());
        assert!(young.exists());
    }

    #[test]
    fn no_keeps_everything() {
        let (_e, old, young) = encrypt(false);
        assert!(old.exists() && young.exists());
    }
}
