//! DE: #412: Eine ausdrückliche Freigabe erlaubt Ziele ohne wirksame Dateirechte.
//! EN: #412: An explicit opt-in permits targets without effective file permissions.
#![allow(clippy::unwrap_used)]

use crate::fs_test_switches::fat_masks;
use crate::io::output::TempOutput;
use std::io::Write;

#[test]
fn unprotected_file_requires_explicit_opt_in_and_does_not_leak_between_threads() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("plain");
    let _fat = fat_masks(0o022, 0o077);
    assert!(TempOutput::secret_file(&target).is_err());
    assert!(!target.exists());
    assert!(!crate::io::allow_unprotected_target(true));
    let (output, mut file) = TempOutput::secret_file(&target).unwrap();
    file.write_all(b"synthetic output").unwrap();
    file.sync_all().unwrap();
    drop(file);
    output.publish().unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"synthetic output");
    std::thread::spawn(|| {
        let root = tempfile::tempdir().unwrap();
        let _fat = fat_masks(0o022, 0o077);
        assert!(TempOutput::secret_file(&root.path().join("other")).is_err());
    })
    .join()
    .unwrap();
    assert!(crate::io::allow_unprotected_target(false));
    assert!(TempOutput::secret_file(&root.path().join("again")).is_err());
}

#[test]
fn unprotected_directory_requires_explicit_opt_in() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("plain-dir");
    let _fat = fat_masks(0o077, 0o022);
    assert!(TempOutput::dir(&target).is_err());
    assert!(!target.exists());
    assert!(!crate::io::allow_unprotected_target(true));
    let output = TempOutput::dir(&target).unwrap();
    assert!(output.path().exists());
    drop(output);
    assert!(crate::io::allow_unprotected_target(false));
}
