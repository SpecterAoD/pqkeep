//! DE: #338 Teil 2: Ohne `renameat2(RENAME_NOREPLACE)` (z. B. FAT) wäre Veröffentlichen nur „prüfen,
//! dann umbenennen“ – in fremd beschreibbaren Ordnern abgelehnt, in eigenen weiter möglich.
//! EN: #338 part 2: without `renameat2(RENAME_NOREPLACE)` (e.g. FAT) publishing would only be "check,
//! then rename" – refused in foreign-writable directories, still possible in own ones.
#![allow(clippy::unwrap_used)]
use crate::fs_test_switches::without_rename_noreplace;
use crate::io::output::TempOutput;
use std::fs;
use std::os::unix::fs::PermissionsExt;

fn chmod(path: &std::path::Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn race_338_directory_publish_without_noreplace_is_refused_in_shared_dir() {
    let root = tempfile::tempdir().unwrap();
    chmod(root.path(), 0o777);
    let target = root.path().join("out");
    let output = TempOutput::dir(&target).unwrap();
    let _fallback = without_rename_noreplace();
    let result = output.publish();
    assert!(
        matches!(
            result,
            Err(crate::Error::InvalidInput {
                field: "shared_directory"
            })
        ),
        "{result:?}"
    );
    assert!(!target.exists());
    // DE: Eigener Temporärordner aufgeräumt. EN: Own temporary directory cleaned up.
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
}

#[test]
fn race_338_directory_publish_without_noreplace_works_in_own_dir() {
    let root = tempfile::tempdir().unwrap();
    chmod(root.path(), 0o700);
    let target = root.path().join("out");
    let output = TempOutput::dir(&target).unwrap();
    let _fallback = without_rename_noreplace();
    output.publish().unwrap();
    assert!(target.is_dir());
}

#[test]
fn race_338_key_and_factor_without_hard_links_use_the_guarded_fallback() {
    // DE: vfat: `EPERM` statt „nicht unterstützt“ – vorher scheiterte jede Ausgabe (#338 Teil 2).
    // EN: vfat: `EPERM` instead of "unsupported" – every output failed before (#338 part 2).
    let root = tempfile::tempdir().unwrap();
    chmod(root.path(), 0o700);
    let _vfat = crate::fs_test_switches::hard_links_like_vfat();
    let keys = crate::fault_fixture_tests::Keys::new(false);
    let key = root.path().join("key.json");
    crate::envelope::io::save(&keys.old, &key, crate::envelope::io::Overwrite::No).unwrap();
    keys.assert_valid(&key, &keys.old);
    crate::crypto::factor::Factor::create(&root.path().join("factor")).unwrap();
    let _no_noreplace = without_rename_noreplace();
    crate::crypto::factor::Factor::create(&root.path().join("factor2")).unwrap();
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 3);
}

#[test]
fn race_338_directory_publish_without_noreplace_is_refused_in_own_sticky_dir() {
    // DE: Eigener Ordner 01777: Fremde können den Zielnamen zwischen Prüfung und Umbenennen
    //     anlegen, und wir dürften ihn ersetzen (CodeRabbit #440). EN: Own 01777 directory: others can
    //     create the target name between check and rename, and we could replace it.
    let root = tempfile::tempdir().unwrap();
    chmod(root.path(), 0o1777);
    let target = root.path().join("out");
    let output = TempOutput::dir(&target).unwrap();
    let _fallback = without_rename_noreplace();
    let result = output.publish();
    assert!(
        matches!(
            result,
            Err(crate::Error::InvalidInput {
                field: "shared_directory"
            })
        ),
        "{result:?}"
    );
    assert!(!target.exists());
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
}

/// DE: Konkurrierender Prozess: legt `factor` neben der Zwischendatei an.
/// EN: Concurrent process: creates `factor` next to the staging file.
fn create_foreign_factor(temp: &std::path::Path) {
    fs::write(temp.parent().unwrap().join("factor"), b"existing").unwrap();
}

#[test]
fn race_338_existing_target_is_never_replaced_by_the_fallback() {
    use crate::fault_fixture_tests::plan;
    use crate::fault_io_tests::{Action, Point, Scope};
    let root = tempfile::tempdir().unwrap();
    chmod(root.path(), 0o700);
    let target = root.path().join("factor");
    let _vfat = crate::fs_test_switches::hard_links_like_vfat();
    let _no_noreplace = without_rename_noreplace();
    // DE: Erst nach der Vorabprüfung, direkt vor dem Umbenennen im Rückfallweg (CodeRabbit #440).
    // EN: Only after the initial check, right before the rename on the fallback path.
    let scope = Scope::new(
        root.path(),
        plan(Point::BeforeRename, Action::Run(create_foreign_factor)),
    );
    let result = crate::crypto::factor::Factor::create(&target);
    scope.finish();
    assert!(
        matches!(
            result,
            Err(crate::Error::Io(std::io::ErrorKind::AlreadyExists))
        ),
        "{result:?}"
    );
    assert_eq!(fs::read(&target).unwrap(), b"existing");
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
}
