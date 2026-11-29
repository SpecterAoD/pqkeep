//! DE: Echte Windows-Traversierung mit Wachstum, WTF8-Reihenfolge und Skip-Namen.
//! EN: Actual Windows traversal with growth, WTF8 order and skipped names.
#![allow(clippy::unwrap_used)]
use crate::files::{SkipReason, paths};
use std::{ffi::OsString, os::windows::ffi::OsStringExt};

fn fixtures(root: &std::path::Path) -> Vec<(OsString, SkipReason)> {
    for directory in ["ad", "zd"] {
        std::fs::create_dir(root.join(directory)).unwrap();
        std::fs::write(root.join(directory).join("file"), b"public fixture").unwrap();
    }
    for index in 0..65 {
        std::fs::write(root.join(format!("file-{index:03}")), b"public fixture").unwrap();
    }
    let skips = vec![
        (OsString::from_wide(&[0xd800]), SkipReason::NonUtf8Name),
        (
            OsString::from(format!("\u{e000}{}", "ä".repeat(128))),
            SkipReason::InvalidName,
        ),
        (
            OsString::from(format!("\u{10000}{}", "ä".repeat(128))),
            SkipReason::InvalidName,
        ),
    ];
    for (name, _) in &skips {
        std::fs::write(root.join(name), b"public fixture").unwrap();
    }
    skips
}

#[test]
fn native_windows_tree_keeps_files_and_std_wtf8_order_of_lossy_and_invalid_skips() {
    let root = tempfile::tempdir().unwrap();
    let mut expected = fixtures(root.path());
    expected.sort_by(|a, b| a.0.cmp(&b.0));
    let (entries, skipped) = super::walk::collect_dir(root.path()).unwrap();
    assert_eq!(entries.len(), 69);
    assert_eq!(skipped.len(), expected.len());
    for (entry, (path, reason)) in skipped.try_iter().unwrap().zip(expected) {
        let entry = entry.unwrap();
        let equal = entry.path().unwrap() == path.to_string_lossy();
        assert!(equal);
        assert_eq!(entry.reason().unwrap(), reason);
    }
    let mut previous: Option<String> = None;
    let mut files = 0;
    for entry in entries.try_iter().unwrap() {
        let entry = entry.unwrap();
        if let Some(previous) = &previous {
            assert!(previous.as_str() < entry.path().unwrap());
        }
        if !entry.is_directory() {
            files += 1;
            assert_eq!(entry.size(), 14);
        }
        previous = Some(entry.path().unwrap().to_owned());
    }
    assert_eq!(files, 67);
}

#[test]
fn native_windows_depth_boundary_rejects_the_next_directory_without_descending() {
    let root = tempfile::tempdir().unwrap();
    let mut directory = root.path().to_path_buf();
    for _ in 0..=paths::MAX_DEPTH {
        directory.push("d");
    }
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(directory.join("must-not-be-visited"), b"public fixture").unwrap();
    let (entries, skipped) = super::walk::collect_dir(root.path()).unwrap();
    assert_eq!(entries.len(), paths::MAX_DEPTH);
    assert_eq!(skipped.len(), 1);
    assert_eq!(
        skipped.get(0).unwrap().reason().unwrap(),
        SkipReason::InvalidName
    );
}
