//! DE: #338 (Windows): Beim Aufräumen nach einem Fehler ist die eigene Zwischendatei noch ohne
//! „Löschen teilen“ offen – niemand kann sie wegbenennen und eine fremde Datei unterschieben, die
//! dann gelöscht würde. Gelöscht wird über das Handle.
//! EN: #338 (Windows): during cleanup after a failure our staging file is still open without
//! delete sharing – nobody can rename it away and substitute a foreign file that would then be
//! deleted. Deletion happens via the handle.
#![allow(clippy::unwrap_used)]
use super::{Overwrite, write_temp};
use crate::fault_fixture_tests::plan;
use crate::fault_io_tests::{Action, Failure, Point, Scope};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

fn substitute_victim(temp: &Path) {
    let root = temp.parent().unwrap();
    if fs::rename(temp, root.join("moved")).is_ok() {
        fs::rename(root.join("victim"), temp).unwrap();
    }
}

#[test]
fn race_338_cleanup_never_deletes_a_substituted_file() {
    let root = tempfile::tempdir().unwrap();
    let temp = root.path().join("key.json.tmp-w");
    let out = root.path().join("key.json");
    fs::write(root.path().join("victim"), b"victim data").unwrap();
    let scope = Scope::sequence(
        root.path(),
        vec![
            plan(
                Point::AfterTempCreate,
                Action::Fail(Failure::Kind(ErrorKind::Other)),
            ),
            plan(Point::BeforeRemoveFile, Action::Run(substitute_victim)),
        ],
    );
    let result = write_temp(&temp, &out, b"new", Overwrite::No, (false, false));
    scope.finish();
    assert!(result.is_err());
    assert_eq!(
        fs::read(root.path().join("victim")).unwrap(),
        b"victim data"
    );
    assert!(!temp.exists() && !out.exists() && !root.path().join("moved").exists());
}
