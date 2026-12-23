//! Leftovers of aborted runs (#338): without a terminal only a notice (the leftover stays), a young
//! leftover is never reported.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use pqkeep::crypto::age_key;

const OLD: &str = ".bericht.txt.age.tmp-0123456789abcdef";
const YOUNG: &str = ".bericht.txt.age.tmp-fedcba9876543210";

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
    let (_, public) = age_key::generate().unwrap();
    let recipient = age_key::recipient(&public).unwrap();
    let mut args = vec!["--lang", "en", "age", "encrypt", "bericht.txt"];
    args.extend(["--recipient", &recipient, "-o", "bericht.txt.age"]);
    let (code, _, err) = common::pqkeep(&args, "", dir.path());
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("leftovers"), "{err}");
    assert!(err.contains(OLD), "{err}");
    assert!(!err.contains(YOUNG), "{err}");
    assert!(old.exists() && young.exists());
}
