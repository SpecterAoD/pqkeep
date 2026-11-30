//! DE: Echte Quellhandles, Austausch, Speichersperre und Fehlerbereinigung.
//! EN: Actual source handles, replacement, memory locks and failure cleanup.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::locked_owner_test_support::{isolated_test, locked};

fn physical(directory: &Directory) {
    let state = directory.0.get();
    locked(state);
    locked(&state.file);
    locked(&state.identity);
    #[cfg(target_os = "linux")]
    {
        locked(&state.via);
        locked(state.via.as_ref().unwrap().encoded().unwrap());
    }
    #[cfg(windows)]
    {
        let mut query =
            SecretState::new(pqkeep_platform::memory_fixture::MemoryLockQuery::empty()).unwrap();
        let address = std::ptr::from_ref(state).addr();
        assert!(query.get_mut().is_locked(address).unwrap());
        assert!(
            query
                .get_mut()
                .is_locked(address + size_of_val(state) - 1)
                .unwrap()
        );
        locked(directory.identity_record().unwrap());
    }
}

#[test]
fn directory_identity_mismatch_is_rejected_and_own_state_stays_locked_on_move() {
    let root = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let path = NativePath::from_io_path(root.path()).unwrap();
    let expected = Identity::at(root.path()).unwrap();
    let foreign = Identity::at(other.path()).unwrap();
    assert!(
        matches!(Directory::open(&path, &foreign), Err(error) if error == source_open::changed())
    );
    let directory = Directory::open(&path, &expected).unwrap();
    physical(&directory);
    assert!(
        Identity::of(directory.file().unwrap())
            .unwrap()
            .matches(&expected)
    );
    let address = std::ptr::from_ref(directory.0.get());
    let moved = Box::new(directory);
    assert!(std::ptr::eq(address, std::ptr::from_ref(moved.0.get())));
    physical(&moved);
}

#[cfg(target_os = "linux")]
#[test]
fn renamed_directory_lookup_reads_only_the_checked_open_object() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let moved = root.path().join("moved");
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("own"), b"public own fixture").unwrap();
    let path = NativePath::from_io_path(&source).unwrap();
    let expected = Identity::at(&source).unwrap();
    let directory = Directory::open(&path, &expected).unwrap();
    std::fs::rename(&source, &moved).unwrap();
    std::fs::create_dir(&source).unwrap();
    std::fs::write(source.join("foreign"), b"public foreign fixture").unwrap();
    let via = directory.lookup(&path).unwrap();
    let own = NativePath::joined(via, &NativePath::from_native(b"own").unwrap()).unwrap();
    let foreign = NativePath::joined(via, &NativePath::from_native(b"foreign").unwrap()).unwrap();
    let mut record = SecretState::new(pqkeep_platform::SourceMetadata::empty()).unwrap();
    own.identity_into(record.get_mut()).unwrap();
    assert!(record.get().is_file());
    assert!(matches!(
        foreign.identity_into(record.get_mut()),
        Err(Error::Io(std::io::ErrorKind::NotFound))
    ));
    assert!(
        matches!(Directory::open(&path, &expected), Err(error) if error == source_open::changed())
    );
}

#[test]
fn source_file_open_requires_actual_snapshot_identity_and_size() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("source");
    let other = root.path().join("other");
    std::fs::write(&source, b"public").unwrap();
    std::fs::write(&other, b"public").unwrap();
    let path = NativePath::from_io_path(&source).unwrap();
    let expected = Identity::at(&source).unwrap();
    let foreign = Identity::at(&other).unwrap();
    assert!(source_open::open_file_native(&path, &expected, 6).is_ok());
    assert!(
        matches!(source_open::open_file_native(&path, &foreign, 6), Err(error) if error == source_open::changed())
    );
    assert!(
        matches!(source_open::open_file_native(&path, &expected, 5), Err(error) if error == source_open::changed())
    );
    std::fs::write(&source, b"different size").unwrap();
    assert!(
        matches!(source_open::open_file_native(&path, &expected, 6), Err(error) if error == source_open::changed())
    );
}

#[test]
fn checked_directory_unwind_releases_own_handle_and_memory_locks() {
    isolated_test(
        "files::source_directory::tests::cleanup_child",
        "PQKEEP_SOURCE_DIRECTORY_CLEANUP",
    );
}

#[test]
#[ignore = "DE/EN: Eigenes begrenztes Kind / own bounded child"]
fn cleanup_child() {
    assert_eq!(
        std::env::var("PQKEEP_SOURCE_DIRECTORY_CLEANUP").unwrap(),
        "1"
    );
    let root = tempfile::tempdir().unwrap();
    let path = NativePath::from_io_path(root.path()).unwrap();
    let expected = Identity::at(root.path()).unwrap();
    drop(Directory::open(&path, &expected).unwrap());
    let baseline = crate::hardening::memlock::stats().locked_pages;
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let directory = Directory::open(&path, &expected).unwrap();
            physical(&directory);
            std::panic::resume_unwind(Box::new(()));
        }))
        .is_err()
    );
    assert_eq!(crate::hardening::memlock::stats().locked_pages, baseline);
    // DE: Unter Windows belegt das Umbenennen, dass kein Schutzhandle uebrig ist.
    // EN: On Windows renaming proves no no-delete-sharing guard handle remains.
    let moved = root.path().with_extension("source-directory-cleanup");
    std::fs::rename(root.path(), &moved).unwrap();
    std::fs::rename(&moved, root.path()).unwrap();
}
