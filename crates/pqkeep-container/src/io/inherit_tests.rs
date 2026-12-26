//! Open key, source and output files are not passed on to child processes (#150).
#![allow(clippy::unwrap_used)]

use super::source_open::open_regular;
use super::{TempOutput, regular_file};
use std::path::Path;
use std::process::Command;

/// Whether a child process started now has a descriptor of a file in `dir`.
fn child_has(dir: &Path) -> bool {
    let list = Command::new("ls").args(["-l", "/proc/self/fd"]).output();
    let list = String::from_utf8(list.unwrap().stdout).unwrap();
    assert!(list.contains("/proc/"), "control: no descriptors listed");
    list.contains(dir.to_str().unwrap())
}

#[test]
fn open_files_are_not_inherited() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("key");
    std::fs::write(&source, b"x").unwrap();
    let key = open_regular(&source).unwrap();
    let data = regular_file(&source).unwrap();
    let unnamed = TempOutput::secret_file(&dir.path().join("a")).unwrap();
    let forced = crate::fsutil::named_temps_only();
    let named = TempOutput::secret_file(&dir.path().join("b")).unwrap();
    assert!(!child_has(dir.path()));

    let inheritable = rustix::io::dup(&key).unwrap();
    assert!(child_has(dir.path()), "control: a plain copy is inherited");
    drop((inheritable, key, data, unnamed, forced, named));
}
