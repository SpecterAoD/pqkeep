//! DE: #465: `Leftover::remove` entfernt nur Objekte des eigenen Kontos (Windows: Eigentümer-SID am Handle).
//! EN: #465: `Leftover::remove` removes only objects of the own account (Windows: owner SID on the handle).
#![allow(clippy::unwrap_used)]

use super::Leftover;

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
