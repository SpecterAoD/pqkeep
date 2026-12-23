//! DE: #397, Dateien: echte Ursachen beim Verlinken und Aufräumen, Eintragsgrenze beim Schreiben,
//! gleich lange Quelländerung während des Lesens.
//! EN: #397, files: real causes when linking and cleaning up, entry limit when writing, source
//! change of equal length while reading.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use super::race_tests::{encrypt, pass};
use crate::Error;
use crate::fault_fixture_tests::{assert_no_temps, plan};
use crate::fault_io_tests::{Action, Point, Scope};
use crate::fs_identity::link_handle;

#[test]
fn link_by_handle_reports_the_real_cause() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("a");
    fs::write(&source, b"inhalt / content").unwrap();
    let handle = fs::File::open(&source).unwrap();
    // DE: Positivkontrolle. EN: Positive control.
    assert!(link_handle(&handle, &root.path().join("b")).unwrap());
    let error = link_handle(&handle, &root.path().join("x".repeat(256))).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidFilename);
}

#[test]
fn leftover_directory_reports_why_its_content_stays() {
    use std::os::unix::fs::PermissionsExt;
    // DE: root umgeht Ordnerrechte. EN: root bypasses directory permissions.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let rest = root.path().join("rest");
    let locked = rest.join("b");
    fs::create_dir_all(&locked).unwrap();
    fs::write(rest.join("a"), b"weg / gone").unwrap();
    fs::write(rest.join("c"), b"weg / gone").unwrap();
    fs::write(locked.join("bleibt"), b"rest").unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).unwrap();
    let result = crate::io::Leftover::bind(&rest).unwrap().remove();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(result, Err(Error::Io(ErrorKind::PermissionDenied)));
    // DE: Alles Löschbare ist trotzdem weg. EN: Everything removable is gone nevertheless.
    assert!(!rest.join("a").exists() && !rest.join("c").exists());
    assert!(locked.join("bleibt").exists());
}

/// DE: Konkurrierender Prozess: gleich langer, anderer Inhalt in derselben Datei.
/// EN: Concurrent process: different content of equal length in the same file.
fn rewrite_same_length(path: &Path) {
    use std::io::Write;
    // DE: Älteres Linux stempelt in Takten von einigen Millisekunden.
    // EN: Older Linux stamps in ticks of a few milliseconds.
    std::thread::sleep(std::time::Duration::from_millis(50));
    let mut file = fs::OpenOptions::new().write(true).open(path).unwrap();
    file.write_all(&vec![b'B'; 300_000]).unwrap();
}

#[test]
fn a_same_length_change_while_reading_aborts() {
    let root = tempfile::tempdir().unwrap();
    let (source, target) = (root.path().join("a"), root.path().join("out"));
    fs::write(&source, vec![b'A'; 300_000]).unwrap();
    let pass = pass();
    let scope = Scope::new(
        root.path(),
        plan(Point::AfterSourceOpen, Action::Run(rewrite_same_length)),
    );
    let result = encrypt(&source, &target, &pass);
    scope.finish();
    let changed = Error::InvalidInput {
        field: "source_changed",
    };
    assert_eq!(result.err(), Some(changed));
    assert!(!target.exists());
    assert_no_temps(root.path());
    // DE: Positivkontrolle: ohne Änderung gelingt es. EN: Positive control: works when unchanged.
    encrypt(&source, &target, &pass).unwrap();
}

#[test]
fn entry_count_ends_at_the_reader_limit() {
    let limit = usize::try_from(super::paths::MAX_ENTRIES).unwrap();
    assert_eq!(super::walk::check_count(limit), Ok(()));
    let too_many = Error::InvalidInput { field: "entries" };
    assert_eq!(super::walk::check_count(limit + 1), Err(too_many));
}
