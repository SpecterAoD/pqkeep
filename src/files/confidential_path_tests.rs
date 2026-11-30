#![allow(clippy::unwrap_used)]
use super::*;
use crate::locked_owner_test_support::{isolated_test, locked};

fn physical(path: &ConfidentialPath) {
    let state = path.0.get();
    locked(state);
    locked(&state.path);
    locked(&state.lock);
    locked(path.expose().as_os_str().as_encoded_bytes());
    #[cfg(windows)]
    {
        let mut query =
            SecretState::new(pqkeep_platform::memory_fixture::MemoryLockQuery::empty()).unwrap();
        let owner = std::ptr::from_ref(state).addr();
        assert!(query.get_mut().is_locked(owner).unwrap());
        assert!(
            query
                .get_mut()
                .is_locked(owner + size_of_val(state) - 1)
                .unwrap()
        );
        let (start, bytes) = state.path.allocation_range();
        if bytes != 0 {
            assert!(query.get_mut().is_locked(start).unwrap());
            assert!(query.get_mut().is_locked(start + bytes - 1).unwrap());
        }
    }
}

#[test]
fn actual_native_path_record_and_payload_stay_locked_across_moves() {
    let source = Path::new("public root/ä.txt");
    let path = ConfidentialPath::from_path(source).unwrap();
    let address = std::ptr::from_ref(path.0.get());
    let moved = Box::new(path);
    assert!(std::ptr::eq(address, std::ptr::from_ref(moved.0.get())));
    physical(&moved);
    assert_eq!(moved.expose(), source);
    let duplicate = moved.try_duplicate().unwrap();
    physical(&duplicate);
    assert_eq!(duplicate.expose(), source);
    let distinct =
        moved.0.get().path.allocation_range().0 != duplicate.0.get().path.allocation_range().0;
    assert!(distinct);
    assert_eq!(format!("{duplicate:?}"), "ConfidentialPath([REDACTED])");
}

#[test]
fn relative_component_join_matches_actual_std_bytes() {
    for base in ["", ".", "..", "public", "public/", "/", "/public//a/", "C:"] {
        let source = ConfidentialPath::from_path(Path::new(base)).unwrap();
        for leaf in ["a", "ä.txt", "空白 file", "trailing."] {
            let joined = source.join_component(leaf).unwrap();
            physical(&joined);
            assert_eq!(
                joined.expose().as_os_str(),
                Path::new(base).join(leaf).as_os_str()
            );
        }
        for leaf in ["", ".", "..", "/", "a/b", "a\0b"] {
            assert!(source.join_component(leaf).is_err());
            assert_eq!(source.expose().as_os_str(), Path::new(base).as_os_str());
            physical(&source);
        }
    }
}

#[cfg(windows)]
#[test]
fn verbatim_drive_unc_and_mixed_separators_match_actual_std() {
    for base in [
        r"C:",
        r"C:public",
        r"C:\",
        r"\public",
        r"\\server\share",
        r"\\?\C:",
        r"\\?\C:\",
        r"\\?\C:\public\..\file",
        r"\\?\C:\public/",
        r"\\?\UNC\server\share",
        r"\\?\volume",
        r"\\.\device",
        r"\\?\C:\a\\b",
    ] {
        let source = ConfidentialPath::from_path(Path::new(base)).unwrap();
        for leaf in ["leaf", "ä.txt"] {
            let joined = source.join_component(leaf).unwrap();
            physical(&joined);
            assert_eq!(
                joined.expose().as_os_str(),
                Path::new(base).join(leaf).as_os_str()
            );
        }
    }
}

#[test]
fn native_path_unwind_cleanup_is_bounded() {
    isolated_test(
        "files::confidential_path::tests::cleanup_child",
        "PQKEEP_NATIVE_PATH_CLEANUP",
    );
}

#[cfg(windows)]
#[test]
fn bare_verbatim_disk_join_preserves_the_implicit_root() {
    for (base, expected) in [
        (r"C:", r"C:leaf"),
        (r"\\?\C:", r"\\?\C:\leaf"),
        (r"\\?\c:", r"\\?\c:\leaf"),
        (r"\\?\C:\", r"\\?\C:\leaf"),
    ] {
        assert_eq!(Path::new(base).join("leaf").as_os_str(), expected);
        let source = ConfidentialPath::from_path(Path::new(base)).unwrap();
        let joined = source.join_component("leaf").unwrap();
        physical(&joined);
        assert_eq!(joined.expose().as_os_str(), expected);
    }
}

#[test]
#[ignore = "Own bounded cleanup child, executed by parent"]
fn cleanup_child() {
    assert_eq!(std::env::var("PQKEEP_NATIVE_PATH_CLEANUP").unwrap(), "1");
    drop(ConfidentialPath::from_path(Path::new("warmup")).unwrap());
    let before = crate::hardening::memlock::stats().locked_pages;
    assert!(
        std::panic::catch_unwind(|| {
            let path = ConfidentialPath::from_path(Path::new("public unwind fixture")).unwrap();
            physical(&path);
            let joined = path.join_component("leaf").unwrap();
            physical(&joined);
            std::panic::resume_unwind(Box::new(()));
        })
        .is_err()
    );
    assert_eq!(crate::hardening::memlock::stats().locked_pages, before);
}

#[cfg(target_os = "linux")]
#[test]
fn actual_factory_denial_preserves_existing_path_and_parent_budget() {
    use rustix::process::{Resource, getrlimit};
    let before = getrlimit(Resource::Memlock);
    isolated_test(
        "files::confidential_path::tests::denial_child",
        "PQKEEP_PATH_FACTORY_DENIAL",
    );
    assert_eq!(getrlimit(Resource::Memlock), before);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "Own bounded kernel-denial child, executed by parent"]
fn denial_child() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    assert_eq!(std::env::var("PQKEEP_PATH_FACTORY_DENIAL").unwrap(), "1");
    let original = ConfidentialPath::from_path(Path::new("public original")).unwrap();
    let mut retained = Vec::with_capacity(4096);
    let baseline = crate::hardening::memlock::stats().locked_pages;
    let mut limit = getrlimit(Resource::Memlock);
    limit.current = Some(0);
    setrlimit(Resource::Memlock, limit).unwrap();
    let mut denied = false;
    for _ in 0..4096 {
        match ConfidentialPath::from_path(Path::new("public factory fixture")) {
            Ok(path) => retained.push(path),
            Err(error) => {
                assert_eq!(error, Error::MemoryLock);
                denied = true;
                break;
            }
        }
    }
    assert!(denied);
    assert!(matches!(
        ConfidentialPath::from_path(Path::new("public factory fixture")),
        Err(Error::MemoryLock)
    ));
    physical(&original);
    assert_eq!(original.expose(), Path::new("public original"));
    drop(retained);
    assert_eq!(crate::hardening::memlock::stats().locked_pages, baseline);
}
