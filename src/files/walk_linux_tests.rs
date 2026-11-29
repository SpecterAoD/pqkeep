//! DE: Echte Bäume, Sortier-/Skip-Vertrag und maximale erlaubte Rekursion.
//! EN: Actual trees, sorting/skip contract and maximum permitted recursion.
#![allow(clippy::unwrap_used)]
use crate::{
    Error,
    files::{SkipReason, paths},
};
use std::path::Path;
use std::{
    ffi::OsStr,
    os::unix::{ffi::OsStrExt, fs::symlink},
};

fn fixture(root: &Path) {
    for name in ["a-dir", "z-dir"] {
        std::fs::create_dir(root.join(name)).unwrap();
        std::fs::write(root.join(name).join("file"), b"public fixture").unwrap();
    }
    for name in ["m.txt", "CON", "a-dir/CON", "z-dir/space "] {
        std::fs::write(root.join(name), b"public fixture").unwrap();
    }
    std::fs::write(root.join(OsStr::from_bytes(b"bad\xff")), b"public fixture").unwrap();
    symlink(root.join("missing"), root.join("link")).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        root.join("pipe"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        0,
    )
    .unwrap();
}

#[test]
fn actual_tree_keeps_global_entry_sort_and_prior_depth_first_skip_order() {
    let root = tempfile::tempdir().unwrap();
    fixture(root.path());
    let (entries, skipped) = super::super::walk::collect_dir(root.path()).unwrap();
    let expected = ["a-dir", "a-dir/file", "m.txt", "z-dir", "z-dir/file"];
    assert_eq!(entries.len(), expected.len());
    for (entry, expected) in entries.try_iter().unwrap().zip(expected) {
        let entry = entry.unwrap();
        let equal = entry.path().unwrap() == expected;
        assert!(equal);
        assert_eq!(
            entry.is_directory(),
            !expected.contains('/') && expected.ends_with("-dir")
        );
        assert_eq!(entry.size(), if entry.is_directory() { 0 } else { 14 });
    }
    let expected = [
        ("CON", SkipReason::InvalidName),
        ("bad�", SkipReason::NonUtf8Name),
        ("link", SkipReason::Symlink),
        ("pipe", SkipReason::Special),
        ("a-dir/CON", SkipReason::InvalidName),
        ("z-dir/space ", SkipReason::InvalidName),
    ];
    assert_eq!(skipped.len(), expected.len());
    for (entry, (path, reason)) in skipped.try_iter().unwrap().zip(expected) {
        let entry = entry.unwrap();
        let equal = entry.path().unwrap() == path;
        assert!(equal);
        assert_eq!(entry.reason().unwrap(), reason);
    }
}

#[test]
fn maximum_depth_is_reached_without_following_or_descending_into_invalid_children() {
    let root = tempfile::tempdir().unwrap();
    let mut directory = root.path().to_path_buf();
    for depth in 1..=paths::MAX_DEPTH + 1 {
        directory.push("d");
        std::fs::create_dir(&directory).unwrap();
        if depth == paths::MAX_DEPTH - 1 {
            std::fs::write(directory.join("file"), b"public fixture").unwrap();
        }
    }
    std::fs::write(directory.join("must-not-be-visited"), b"public fixture").unwrap();
    let (entries, skipped) = super::super::walk::collect_dir(root.path()).unwrap();
    assert_eq!(entries.len(), paths::MAX_DEPTH + 1);
    assert_eq!(skipped.len(), 1);
    let rejected = vec!["d"; paths::MAX_DEPTH + 1].join("/");
    let equal = skipped.get(0).unwrap().path().unwrap() == rejected;
    assert!(equal);
    assert_eq!(
        skipped.get(0).unwrap().reason().unwrap(),
        SkipReason::InvalidName
    );
}

#[test]
fn source_directory_nul_keeps_the_existing_native_io_error_class() {
    assert!(matches!(
        super::super::walk::collect_dir(Path::new("public\0fixture")),
        Err(Error::Io(std::io::ErrorKind::InvalidInput))
    ));
}
