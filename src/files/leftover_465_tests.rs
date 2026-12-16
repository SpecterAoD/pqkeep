//! DE: #465: `Leftover::remove` entfernt nur Objekte des eigenen Kontos (Windows: Eigentümer-SID am Handle).
//! EN: #465: `Leftover::remove` removes only objects of the own account (Windows: owner SID on the handle).
#![allow(clippy::unwrap_used)]

use super::Leftover;
use std::path::Path;

fn set_owner(path: &Path, sid: &str) {
    let out = std::process::Command::new("icacls")
        .arg(path)
        .args(["/setowner", sid])
        .output()
        .unwrap();
    assert!(out.status.success(), "icacls /setowner {sid} failed");
}

#[test]
fn foreign_owned_file_is_not_removed() {
    let dir = tempfile::tempdir().unwrap();
    let own = dir.path().join("own");
    std::fs::write(&own, b"rest").unwrap();
    // DE: Positivkontrolle: eigener Rest wird entfernt. EN: Positive control: own leftover is removed.
    Leftover::bind(&own).unwrap().remove().unwrap();
    assert!(!own.exists());
    let foreign = dir.path().join("foreign");
    std::fs::write(&foreign, b"fremd").unwrap();
    let bound = Leftover::bind(&foreign).unwrap();
    set_owner(&foreign, "*S-1-5-32-545");
    assert!(bound.remove().is_err());
    assert_eq!(std::fs::read(&foreign).unwrap(), b"fremd");
}

#[test]
fn system_owned_file_is_not_own() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("system");
    std::fs::write(&path, b"rest").unwrap();
    set_owner(&path, "*S-1-5-18");
    // DE: SYSTEM ist nie das eigene Konto (wie root unter Linux). EN: SYSTEM is never the own account.
    assert!(Leftover::bind(&path).unwrap().remove().is_err());
    assert!(path.exists());
}
