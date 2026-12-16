//! DE: #465: `Leftover::remove` entfernt nur Objekte des eigenen Kontos (Windows: Eigentümer-SID am Handle).
//! EN: #465: `Leftover::remove` removes only objects of the own account (Windows: owner SID on the handle).
#![allow(clippy::unwrap_used)]

use super::Leftover;
#[cfg(windows)]
use std::path::Path;

#[test]
fn own_leftover_is_own() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("own");
    std::fs::write(&path, b"rest").unwrap();
    assert!(Leftover::bind(&path).unwrap().is_own());
}

/// DE: Ein unter dem Namen ausgetauschtes Objekt ist nicht mehr der gebundene, eigene Rest – auch wenn
/// es selbst dem eigenen Konto gehört. EN: An object swapped in under the name is no longer the bound
/// own leftover – even if it belongs to the own account itself.
#[test]
fn swapped_object_is_not_the_bound_leftover() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rest");
    std::fs::write(&path, b"rest").unwrap();
    let bound = Leftover::bind(&path).unwrap();
    std::fs::rename(&path, dir.path().join("weg")).unwrap();
    std::fs::write(&path, b"anderes").unwrap();
    assert!(!bound.is_own());
}

/// DE: Linux: Eine root-eigene Datei ist für ein normales Konto nicht eigen (Gegenstück zu SYSTEM).
/// EN: Linux: a root-owned file is not own for a regular account (counterpart of SYSTEM).
#[cfg(target_os = "linux")]
#[test]
fn root_owned_file_is_not_own() {
    let root = rustix::process::geteuid().is_root();
    assert_eq!(
        Leftover::bind(std::path::Path::new("/etc/passwd"))
            .unwrap()
            .is_own(),
        root
    );
}

#[cfg(windows)]
fn set_owner(path: &Path, sid: &str) {
    let out = std::process::Command::new("icacls")
        .arg(path)
        .args(["/setowner", sid])
        .output()
        .unwrap();
    assert!(out.status.success(), "icacls /setowner {sid} failed");
}

#[cfg(windows)]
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

#[cfg(windows)]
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

/// DE: Eigentümer = eigenes Benutzerkonto (nicht der Standard-Eigentümer eines erhöhten Prozesses) ist eigen.
/// EN: Owner = own user account (not an elevated process's default owner) is own.
#[cfg(windows)]
#[test]
fn file_owned_by_the_token_user_is_own() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("user");
    std::fs::write(&path, b"rest").unwrap();
    // DE: Eigene SID aus `whoami /user` (über SSH ist USERDOMAIN unzuverlässig). EN: Own SID via whoami.
    let out = std::process::Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let sid = text.trim().rsplit(',').next().unwrap().trim_matches('"');
    assert!(sid.starts_with("S-1-5-"), "{text}");
    set_owner(&path, &format!("*{sid}"));
    let bound = Leftover::bind(&path).unwrap();
    assert!(bound.is_own());
    bound.remove().unwrap();
    assert!(!path.exists());
}
