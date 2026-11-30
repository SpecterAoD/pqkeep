//! DE: Echte Handle-Renames mit gesperrtem SDK-Ziel und erhaltenen Fremdzielen.
//! EN: Actual handle renames with protected SDK destination and preserved foreign targets.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::crypto::secret_workspace::SecretWorkspace;
use crate::{
    fs_identity::Identity,
    locked_owner_test_support::{isolated_test, locked},
};
use std::{fs::File, io::Write};

pub(super) fn physical(
    request: &SecretState<pqkeep_platform::RenameInfo>,
    storage: &SecretWorkspace<u64>,
) {
    let state = request.get();
    locked(state);
    let mut query =
        SecretState::new(pqkeep_platform::memory_fixture::MemoryLockQuery::empty()).unwrap();
    let words = storage.expose();
    locked(words);
    for (address, len) in [
        (std::ptr::from_ref(state).addr(), size_of_val(state)),
        (words.as_ptr().addr(), size_of_val(words)),
    ] {
        assert!(query.get_mut().is_locked(address).unwrap());
        assert!(query.get_mut().is_locked(address + len - 1).unwrap());
    }
}

#[test]
fn handle_rename_preserves_foreign_target_and_own_identity_with_relative_names() {
    let root = tempfile::tempdir_in(".").unwrap();
    let temp = root.path().join("public temporary");
    let target = root.path().join("public target ä😀");
    let mut file = super::super::create_file(&temp).unwrap();
    file.write_all(b"public own fixture").unwrap();
    let identity = Identity::of(&file).unwrap();
    std::fs::write(&target, b"public foreign fixture").unwrap();
    let path = NativePath::from_io_path(&target).unwrap();
    assert_eq!(
        path.rename_handle(&file, false),
        Err(Error::Io(std::io::ErrorKind::AlreadyExists))
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"public foreign fixture");
    assert!(Identity::at(&temp).unwrap().matches(&identity));
    path.rename_handle(&file, true).unwrap();
    assert!(!temp.exists());
    assert!(Identity::at(&target).unwrap().matches(&identity));
    assert_eq!(std::fs::read(&target).unwrap(), b"public own fixture");
    let last = root.path().join("public final");
    NativePath::from_io_path(&last)
        .unwrap()
        .rename_handle(&file, false)
        .unwrap();
    assert!(!target.exists());
    assert!(Identity::at(&last).unwrap().matches(&identity));
}

#[test]
fn directory_rename_keeps_no_replace_semantics() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("public source");
    let target = root.path().join("public target");
    std::fs::create_dir(&source).unwrap();
    std::fs::create_dir(&target).unwrap();
    let own = Identity::at(&source).unwrap();
    let foreign = Identity::at(&target).unwrap();
    assert_eq!(
        crate::files::native_publish::rename_directory(&source, &target),
        Err(Error::Io(std::io::ErrorKind::AlreadyExists))
    );
    assert!(Identity::at(&source).unwrap().matches(&own));
    assert!(Identity::at(&target).unwrap().matches(&foreign));
    let free = root.path().join("public free");
    crate::files::native_publish::rename_directory(&source, &free).unwrap();
    assert!(Identity::at(&free).unwrap().matches(&own));
}

#[test]
fn rename_sdk_rejects_invalid_and_oversized_input_without_renaming() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("public source");
    let file = super::super::create_file(&source).unwrap();
    let mut request = SecretState::new(pqkeep_platform::RenameInfo::empty()).unwrap();
    let mut storage =
        SecretWorkspace::<u64>::zeroed(pqkeep_platform::RENAME_STORAGE_WORDS).unwrap();
    let mut oversized = vec![65; 32769];
    *oversized.last_mut().unwrap() = 0;
    for bad in [
        &[][..],
        &[0][..],
        &[65][..],
        &[65, 0, 66, 0][..],
        &oversized,
    ] {
        assert_eq!(
            request
                .get_mut()
                .rename(&file, bad, false, storage.expose_mut())
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        physical(&request, &storage);
        assert!(source.exists());
    }
    request.get_mut().zeroize();
    storage.zeroize();
    assert!(storage.expose().iter().all(|word| *word == 0));
    physical(&request, &storage);
}

#[test]
fn rename_sdk_unwind_releases_actual_locked_storage() {
    isolated_test(
        "files::native_path::windows::rename_tests::cleanup_child",
        "PQKEEP_RENAME_SDK_CLEANUP",
    );
}

#[test]
#[ignore = "DE/EN: Eigenes begrenztes Kind / own bounded child"]
fn cleanup_child() {
    assert_eq!(std::env::var("PQKEEP_RENAME_SDK_CLEANUP").unwrap(), "1");
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("public source");
    let target = root.path().join("public missing-parent/target");
    let file: File = super::super::create_file(&source).unwrap();
    let target = NativePath::from_io_path(&target).unwrap();
    assert!(target.rename_handle(&file, false).is_err());
    let baseline = crate::hardening::memlock::stats().locked_pages;
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut request = SecretState::new(pqkeep_platform::RenameInfo::empty()).unwrap();
            let mut storage =
                SecretWorkspace::<u64>::zeroed(pqkeep_platform::RENAME_STORAGE_WORDS).unwrap();
            physical(&request, &storage);
            assert!(
                request
                    .get_mut()
                    .rename(
                        &file,
                        target.encoded().unwrap(),
                        false,
                        storage.expose_mut()
                    )
                    .is_err()
            );
            physical(&request, &storage);
            std::panic::resume_unwind(Box::new(()));
        }))
        .is_err()
    );
    assert!(source.exists());
    assert_eq!(crate::hardening::memlock::stats().locked_pages, baseline);
}
