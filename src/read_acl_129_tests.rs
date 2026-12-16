//! DE: #129: Windows prüft beim Lesen von Faktor-, Schlüssel- und Token-Dateien die Zugriffsliste wie
//! Linux die Rechtebits. Hilfsweg: `icacls` ändert die ACL, ohne PQKeep-Code zu benutzen.
//! EN: #129: Windows checks the access list when reading factor, key and token files, as Linux checks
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
    assert!(!files::allow_unprotected_target(true));
    let consented = Factor::read(&path);
    assert!(files::allow_unprotected_target(false));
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
    assert!(!files::allow_unprotected_target(true));
    let refused = Factor::read(&path).err();
    assert!(files::allow_unprotected_target(false));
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

#[cfg(feature = "api")]
#[test]
fn token_file_writable_by_everyone_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("api.token");
    crate::api::token::create(&path, Overwrite::No).unwrap();
    crate::api::token::TokenHash::load(&path).unwrap();
    icacls(&path, &["/grant", &format!("{EVERYONE}:(M)")]);
    assert!(crate::api::token::TokenHash::load(&path).is_err());
}

#[cfg(feature = "api")]
#[test]
fn token_file_readable_by_everyone_stays_usable() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("api.token");
    crate::api::token::create(&path, Overwrite::No).unwrap();
    // DE: Der Hash ist nicht geheim; nur Schreiben durch andere ist gefährlich.
    // EN: The hash is not secret; only writing by others is dangerous.
    icacls(&path, &["/grant", &format!("{EVERYONE}:(R)")]);
    crate::api::token::TokenHash::load(&path).unwrap();
}

#[cfg(feature = "api")]
#[test]
fn token_file_with_foreign_owner_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("api.token");
    // DE: Token-Datei erbt die Profil-ACL (eigenes Konto ausdrücklich) und bleibt nach dem Wechsel lesbar.
    // EN: The token file inherits the profile ACL (own account explicitly) and stays readable after the change.
    crate::api::token::create(&path, Overwrite::No).unwrap();
    crate::api::token::TokenHash::load(&path).unwrap();
    icacls(&path, &["/setowner", USERS]);
    assert_eq!(
        crate::api::token::TokenHash::load(&path).err(),
        Some(Error::InvalidInput {
            field: "token_permissions"
        })
    );
}
