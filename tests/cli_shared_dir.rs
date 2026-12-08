//! DE: #338 über die Kommandozeile (mit Sandbox): Schlüssel in einem fremd beschreibbaren Ordner
//! werden mit klarer Meldung abgelehnt; ein eigener Ordner mit privater Gruppe (umask 0002) und
//! ein Sticky-Ordner bleiben nutzbar. Die Prüfung muss vor der Sandbox vorbereitet sein.
//! EN: #338 via the command line (with sandbox): keys in a foreign-writable directory are refused
//! with a clear message; an own directory with a private group (umask 0002) and a sticky directory
//! stay usable. The check must be prepared before the sandbox.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn generate(dir: &Path) -> (i32, String) {
    let pass = format!("{}\n", common::random_passphrase().as_ref().expose_str());
    let args = [
        "--lang",
        "en",
        "generate",
        "--name",
        "k",
        "--out",
        "k.key.json",
        "--passphrase-stdin",
    ];
    let (code, _, err) = common::pqkeep(&args, &pass, dir);
    (code, err)
}

fn dir_with(mode: u32) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
    dir
}

#[test]
fn generate_in_world_writable_directory_is_refused_with_message() {
    let dir = dir_with(0o777);
    let (code, err) = generate(dir.path());
    assert_ne!(code, 0);
    assert!(err.contains("writable by other accounts"), "{err}");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn generate_in_sticky_directory_works() {
    let dir = dir_with(0o1777);
    let (code, err) = generate(dir.path());
    assert_eq!(code, 0, "{err}");
}

#[test]
fn generate_in_own_group_writable_directory_follows_the_private_group() {
    let dir = dir_with(0o775);
    let (code, err) = generate(dir.path());
    if pqkeep_platform::own_group_is_private().unwrap() {
        assert_eq!(code, 0, "{err}");
    } else {
        assert!(err.contains("writable by other accounts"), "{err}");
    }
}
