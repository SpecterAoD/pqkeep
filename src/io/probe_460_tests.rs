//! DE: Vorprüfung von Zielen mit FAT-Masken und Aufräumen leerer Probeobjekte (#460).
//! EN: Target preflight with FAT masks and cleanup of empty probe objects (#460).
#![allow(clippy::unwrap_used)]

use super::{probe_secret_dir, probe_secret_file};
use crate::Error;
use crate::fs_test_switches::fat_masks;

fn is_unprotected(error: &Error) -> bool {
    matches!(
        error,
        Error::InvalidInput {
            field: "readable_by_others"
        }
    )
}

#[test]
fn private_file_probe_leaves_no_output() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("secret");
    probe_secret_file(&target).unwrap();
    assert!(!target.exists());
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}

#[test]
fn fat_file_probe_rejects_before_secret_input_and_cleans_up() {
    let root = tempfile::tempdir().unwrap();
    let _fat = fat_masks(0o022, 0o077);
    let target = root.path().join("secret");
    assert!(is_unprotected(&probe_secret_file(&target).unwrap_err()));
    assert!(!target.exists());
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}

#[test]
fn fat_directory_probe_reports_consent_error_and_cleans_up() {
    let root = tempfile::tempdir().unwrap();
    let _fat = fat_masks(0o077, 0o022);
    let target = root.path().join("secret-dir");
    assert!(is_unprotected(&probe_secret_dir(&target).unwrap_err()));
    assert!(!target.exists());
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}

#[test]
fn private_fat_directory_with_readable_child_files_requires_consent() {
    let root = tempfile::tempdir().unwrap();
    let _fat = fat_masks(0o022, 0o077);
    let target = root.path().join("secret-dir");
    assert!(is_unprotected(&probe_secret_dir(&target).unwrap_err()));
    assert!(!target.exists());
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}
