//! DE: #129: Windows prüft beim Lesen von Faktor- und Schlüsseldateien die Zugriffsliste wie
//! Linux die Rechtebits. Hilfsweg: `icacls` ändert die ACL, ohne PQKeep-Code zu benutzen.
//! EN: #129: Windows checks the access list when reading factor and key files, as Linux checks
//! the permission bits. Helper: `icacls` changes the ACL without using PQKeep code.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::crypto::factor::Factor;
use crate::envelope::{Overwrite, load, save};
use crate::fault_fixture_tests::Keys;
use crate::{Error, files};
use std::path::Path;
use std::process::Command;

/// DE: Wohlbekannte SIDs. EN: Well-known SIDs.
const EVERYONE: &str = "*S-1-1-0";
const USERS: &str = "*S-1-5-32-545";

/// DE: Führt `icacls` aus; ein Fehlschlag ist ein Messfehler und lässt den Test scheitern.
/// EN: Runs `icacls`; a failure is a measurement error and fails the test.
pub(crate) fn icacls(path: &Path, args: &[&str]) {
    let out = Command::new("icacls")
        .arg(path)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "icacls {args:?}: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

fn factor_in(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("usb.factor");
    Factor::create(&path).unwrap();
    // DE: Positivkontrolle: frisch angelegt = privat und lesbar. EN: Positive control.
    Factor::read(&path).unwrap();
    path
}

#[test]
fn factor_readable_by_everyone_is_refused_without_opt_in() {
    let root = tempfile::tempdir().unwrap();
    let path = factor_in(root.path());
    icacls(&path, &["/grant", &format!("{EVERYONE}:(R)")]);
    assert_eq!(
        Factor::read(&path).err(),
        Some(Error::InvalidInput {
            field: "factor_permissions"
        })
    );
    assert!(!crate::io::allow_unprotected_target(true));
    let consented = Factor::read(&path);
    assert!(crate::io::allow_unprotected_target(false));
    assert!(consented.is_ok(), "opt-in keeps the factor usable");
}

#[test]
fn factor_with_foreign_owner_is_refused_even_with_opt_in() {
    let root = tempfile::tempdir().unwrap();
    // DE: Geerbte Profil-ACL nennt das eigene Konto ausdrücklich, damit die Datei nach dem Eigentümerwechsel
    // lesbar bleibt (die private ACL gibt nur OWNER RIGHTS Zugriff). EN: The inherited profile ACL names the
    // own account explicitly, so the file stays readable after the owner change (the private ACL only grants
    // OWNER RIGHTS).
    let path = root.path().join("inherited.factor");
    std::fs::write(&path, crate::crypto::rng::secret(32).unwrap().expose()).unwrap();
    Factor::read(&path).unwrap();
    // DE: Braucht SeRestorePrivilege (Admin, CI-Runner). EN: Needs SeRestorePrivilege (admin, CI runner).
    icacls(&path, &["/setowner", USERS]);
    assert!(!crate::io::allow_unprotected_target(true));
    let refused = Factor::read(&path).err();
    assert!(crate::io::allow_unprotected_target(false));
    assert_eq!(
        refused,
        Some(Error::InvalidInput {
            field: "factor_permissions"
        })
    );
}

#[test]
fn key_file_readable_by_users_warns() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("key.json");
    save(&Keys::new(false).old, &path, Overwrite::No).unwrap();
    assert!(
        load(&path).unwrap().1.is_empty(),
        "private key file: no warning"
    );
    icacls(&path, &["/grant", &format!("{USERS}:(R)")]);
    assert!(
        !load(&path).unwrap().1.is_empty(),
        "open key file must warn"
    );
}
