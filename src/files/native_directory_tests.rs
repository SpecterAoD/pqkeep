//! DE: Echte Kernel-Ausgabe, gesperrte Retention und begrenzte Fehler-/Unwindkinder.
//! EN: Actual kernel output, protected retention and bounded error/unwind children.
#![allow(clippy::unwrap_used)]
use super::*;
use crate::{hardening::memlock, locked_owner_test_support::locked};

pub(super) fn storage(storage: &SecretWorkspace<MaybeUninit<u8>>) {
    storage.assert_metadata_locked();
    locked(storage.expose());
}
pub(super) fn reader(reader: &SecretState<Reader<'_>>) {
    locked(reader.get());
}
pub(super) fn entry(entry: &SecretState<Entry<'_>>) {
    locked(entry.get());
    if let Some(entry) = &entry.get().0 {
        locked(entry.file_name().to_bytes_with_nul());
    }
}

#[test]
fn actual_kernel_names_match_std_without_dot_entries_or_lossy_conversion() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    let root = tempfile::tempdir().unwrap();
    for name in [&b"plain"[..], "ä😀".as_bytes(), &b"bad\xff"[..]] {
        std::fs::write(root.path().join(OsStr::from_bytes(name)), b"public fixture").unwrap();
    }
    let mut expected: Vec<_> = std::fs::read_dir(root.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().as_bytes().to_vec())
        .collect();
    let path = NativePath::from_path(root.path()).unwrap();
    let mut observed = Vec::new();
    visit(&path, |name| {
        locked(name.to_bytes_with_nul());
        observed.push(name.to_bytes().to_vec());
        Ok(())
    })
    .unwrap();
    expected.sort();
    observed.sort();
    let equal = expected == observed;
    assert!(equal);
}

fn kernel_locked_bytes() -> usize {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix("VmLck:"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse::<usize>()
        .unwrap()
        * 1024
}
fn own_fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd").unwrap().count()
}

#[test]
fn actual_directory_failure_unwind_and_mid_read_denial_run_in_owned_child() {
    use rustix::process::{Resource, getrlimit};
    let before = getrlimit(Resource::Memlock);
    crate::locked_owner_test_support::isolated_test(
        "files::native_directory::tests::directory_failure_child",
        "PQKEEP_DIRECTORY_CHILD",
    );
    assert_eq!(getrlimit(Resource::Memlock), before);
}

#[test]
#[ignore = "DE/EN: Nur eigenes begrenztes Kind / bounded own child only"]
fn directory_failure_child() {
    assert_eq!(std::env::var("PQKEEP_DIRECTORY_CHILD").unwrap(), "1");
    let root = tempfile::tempdir().unwrap();
    for index in 0..1000 {
        std::fs::write(
            root.path().join(format!("public-{index:04}")),
            b"public fixture",
        )
        .unwrap();
    }
    let path = NativePath::from_path(root.path()).unwrap();
    let baseline = snapshot();
    assert!(matches!(
        visit(&path, |_| Err(Error::Crypto)),
        Err(Error::Crypto)
    ));
    assert_eq!(snapshot(), baseline);
    let result = std::panic::catch_unwind(|| {
        let _ = visit(&path, |_| std::panic::resume_unwind(Box::new(())));
    });
    assert!(result.is_err());
    assert_eq!(snapshot(), baseline);
    mid_read_denial(&path);
    assert_eq!(snapshot(), baseline);
    let mut called = false;
    assert!(matches!(
        visit(&path, |_| {
            called = true;
            Ok(())
        }),
        Err(Error::MemoryLock)
    ));
    assert!(!called);
    assert_eq!(snapshot(), baseline);
}

fn mid_read_denial(path: &NativePath) {
    use rustix::process::{Resource, getrlimit, setrlimit};
    let mut names = super::super::native_names::NativeNames::prepare().unwrap();
    let mut count = 0;
    let result = visit(path, |name| {
        count += 1;
        names.push(name.to_bytes())?;
        if count == 1 {
            let mut limit = getrlimit(Resource::Memlock);
            limit.current = Some(0);
            setrlimit(Resource::Memlock, limit).unwrap();
        }
        Ok(())
    });
    assert!(matches!(result, Err(Error::MemoryLock)));
    assert!(count > 1 && count < 1000);
    names.rewind();
    names.current().unwrap().unwrap().assert_owner_locked();
}

#[test]
fn real_missing_directory_and_regular_file_are_errors_not_empty_success() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("file");
    std::fs::write(&file, b"public fixture").unwrap();
    for path in [&file, &root.path().join("missing")] {
        let mut called = false;
        let native = NativePath::from_path(path).unwrap();
        assert!(
            visit(&native, |_| {
                called = true;
                Ok(())
            })
            .is_err()
        );
        assert!(!called);
    }
}

fn snapshot() -> (usize, usize, usize) {
    (
        memlock::stats().locked_pages,
        kernel_locked_bytes(),
        own_fd_count(),
    )
}

#[test]
fn native_directory_open_refuses_a_symlink_leaf() {
    let root = tempfile::tempdir().unwrap();
    let link = root.path().join("link");
    std::os::unix::fs::symlink(root.path(), &link).unwrap();
    let native = NativePath::from_path(&link).unwrap();
    let mut called = false;
    assert!(
        visit(&native, |_| {
            called = true;
            Ok(())
        })
        .is_err()
    );
    assert!(!called);
}
