//! DE: Race-Tests für Quellen (#338 PR 4): ein nach dem Durchlauf getauschter Elternordner und eine
//! ersetzte Datei werden erkannt (`source_changed`), es entsteht kein Archiv.
//! EN: Race tests for sources (#338 PR 4): a parent directory swapped after the walk and a replaced
//! file are detected (`source_changed`); no archive is created.
#![allow(clippy::unwrap_used)]

use std::path::Path;

#[cfg(unix)]
use super::race_tests::SECRET;
use super::race_tests::{encrypt, pass};
use crate::Error;
#[cfg(unix)]
use crate::fault_fixture_tests::assert_no_temps;
use crate::fault_fixture_tests::plan;
use crate::fault_io_tests::{Action, Point, Scope};
/// DE: Angreifer tauscht den Unterordner `src/sub` gegen einen Symlink auf `koeder` mit
/// gleichnamiger fremder Datei. EN: Attacker swaps `src/sub` for a symlink to `koeder` holding a
/// foreign file of the same name.
#[cfg(unix)]
fn swap_parent_for_symlink(temp: &Path) {
    let root = temp.parent().unwrap();
    std::fs::rename(root.join("src/sub"), root.join("weg")).unwrap();
    std::os::unix::fs::symlink(root.join("koeder"), root.join("src/sub")).unwrap();
}

#[test]
#[cfg(unix)]
fn swapped_parent_directory_is_never_read() {
    let root = tempfile::tempdir().unwrap();
    let pass = pass();
    std::fs::create_dir_all(root.path().join("koeder")).unwrap();
    std::fs::write(root.path().join("koeder/a"), SECRET).unwrap();
    let src = root.path().join("src");
    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::write(src.join("sub/a"), vec![b'x'; SECRET.len()]).unwrap();
    let archive = root.path().join("archive.pqkf");
    let run = Action::Run(swap_parent_for_symlink);
    let scope = Scope::new(root.path(), plan(Point::AfterTempCreate, run));
    let result = encrypt(&src, &archive, &pass);
    scope.finish();
    assert_eq!(
        result.unwrap_err(),
        Error::InvalidInput {
            field: "source_changed"
        }
    );
    assert!(!archive.exists());
    assert_no_temps(root.path());
}

/// DE: Angreifer ersetzt `src/a` durch eine andere Datei gleicher Größe. EN: Replaces `src/a`
/// with another file of the same size.
fn replace_source_file(temp: &Path) {
    let root = temp.parent().unwrap();
    let a = root.join("src/a");
    let len = usize::try_from(std::fs::metadata(&a).unwrap().len()).unwrap();
    // DE: Alte Datei wegschieben (nicht löschen, sonst vergibt ext4 die Inode-Nummer neu).
    // EN: Move the old file away (not delete, else ext4 reuses the inode number).
    std::fs::rename(&a, root.join("a.alt")).unwrap();
    std::fs::write(&a, vec![b'y'; len]).unwrap();
}

#[test]
fn replaced_source_file_is_detected_on_every_platform() {
    let root = tempfile::tempdir().unwrap();
    let pass = pass();
    let src = root.path().join("src");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(src.join("a"), b"original").unwrap();
    let archive = root.path().join("archive.pqkf");
    let run = Action::Run(replace_source_file);
    let scope = Scope::new(root.path(), plan(Point::AfterTempCreate, run));
    let result = encrypt(&src, &archive, &pass);
    scope.finish();
    assert_eq!(
        result.unwrap_err(),
        Error::InvalidInput {
            field: "source_changed"
        }
    );
    assert!(!archive.exists());
}

/// DE: Angreifer ersetzt `src/a` bzw. `src/sub` durch ein FIFO (Codex-Fund #365).
/// EN: Attacker replaces `src/a` or `src/sub` with a FIFO (Codex finding #365).
#[cfg(target_os = "linux")]
fn fifo_instead(target: &Path) {
    let moved = target.with_extension("alt");
    std::fs::rename(target, moved).unwrap();
    let status = std::process::Command::new("mkfifo")
        .arg(target)
        .status()
        .unwrap();
    assert!(status.success());
}

#[cfg(target_os = "linux")]
fn fifo_file(temp: &Path) {
    fifo_instead(&temp.parent().unwrap().join("src/a"));
}

#[cfg(target_os = "linux")]
fn fifo_dir(temp: &Path) {
    fifo_instead(&temp.parent().unwrap().join("src/sub"));
}

#[test]
#[cfg(target_os = "linux")]
fn fifo_instead_of_source_aborts_without_hanging() {
    for (run, what) in [
        (fifo_file as fn(&Path), "Datei / file"),
        (fifo_dir, "Ordner / dir"),
    ] {
        let root = tempfile::tempdir().unwrap();
        let src = root.path().join("src");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("a"), b"inhalt").unwrap();
        std::fs::write(src.join("sub/b"), b"inhalt").unwrap();
        let (dir, archive) = (root.path().to_path_buf(), root.path().join("archive.pqkf"));
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let pass = pass();
            let scope = Scope::new(&dir, plan(Point::AfterTempCreate, Action::Run(run)));
            let result = encrypt(&dir.join("src"), &dir.join("archive.pqkf"), &pass);
            scope.finish();
            tx.send(result).unwrap();
        });
        // DE: Darf nie blockieren. EN: Must never block.
        let result = rx
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect(what);
        worker.join().unwrap();
        let expected = Error::InvalidInput {
            field: "source_changed",
        };
        assert_eq!(result.unwrap_err(), expected, "{what}");
        assert!(!archive.exists());
    }
}
