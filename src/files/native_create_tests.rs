//! DE: Reale Create-new-Semantik und Verweigerung vor Dateierzeugung.
//! EN: Actual create-new semantics and refusal before file creation.
#![allow(clippy::unwrap_used)]

use super::*;
use std::io::{ErrorKind, Write};

#[test]
fn native_create_preserves_contents_exclusivity_and_invalid_input() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("öffentliche neue Datei");
    let mut file = create_file(&path).unwrap();
    file.write_all(b"public fixture").unwrap();
    assert!(matches!(
        create_file(&path),
        Err(Error::Io(ErrorKind::AlreadyExists))
    ));
    drop(file);
    assert_eq!(std::fs::read(&path).unwrap(), b"public fixture");
    assert!(matches!(
        create_file(Path::new("public\0fixture")),
        Err(Error::Io(ErrorKind::InvalidInput))
    ));
    assert!(matches!(
        create_file(&root.path().join("missing parent/file")),
        Err(Error::Io(ErrorKind::NotFound))
    ));
}

#[cfg(unix)]
#[test]
fn native_create_is_private_and_never_follows_existing_links() {
    use std::os::unix::fs::{MetadataExt, symlink};
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("target");
    let link = root.path().join("link");
    symlink(&target, &link).unwrap();
    assert!(matches!(
        create_file(&link),
        Err(Error::Io(ErrorKind::AlreadyExists))
    ));
    assert!(!target.exists());
    drop(create_file(&target).unwrap());
    assert_eq!(target.metadata().unwrap().mode() & 0o777, 0o600);
    assert!(matches!(
        create_file(&link),
        Err(Error::Io(ErrorKind::AlreadyExists))
    ));
    assert_eq!(std::fs::read(&target).unwrap(), b"");
}

#[cfg(windows)]
#[test]
fn native_create_does_not_share_delete_or_rename() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("public own output");
    let renamed = root.path().join("public replacement");
    let handle = create_file(&path).unwrap();
    assert!(std::fs::remove_file(&path).is_err());
    assert!(std::fs::rename(&path, &renamed).is_err());
    assert!(path.is_file());
    assert!(!renamed.exists());
    drop(handle);
    std::fs::rename(&path, &renamed).unwrap();
    assert!(renamed.is_file());
}

#[cfg(target_os = "linux")]
#[test]
fn native_create_denial_preserves_parent_budget() {
    use rustix::process::{Resource, getrlimit};
    let before = getrlimit(Resource::Memlock);
    crate::locked_owner_test_support::isolated_test(
        "files::native_path::create_tests::denial_child",
        "PQKEEP_CREATE_DENIAL",
    );
    assert_eq!(getrlimit(Resource::Memlock), before);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "DE/EN: Eigenes begrenztes Kind / own bounded child"]
fn denial_child() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    assert_eq!(std::env::var("PQKEEP_CREATE_DENIAL").unwrap(), "1");
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("public retained source");
    std::fs::write(&source, b"public source").unwrap();
    let path = root.path().join("public denied output");
    let mut limit = getrlimit(Resource::Memlock);
    limit.current = Some(0);
    setrlimit(Resource::Memlock, limit).unwrap();
    // DE: Eventuell schon gesperrte Allocatorseiten bis zur echten Verweigerung behalten.
    // EN: Retain possibly reused locked allocator pages until actual kernel denial.
    let mut retained = Vec::with_capacity(4096);
    let mut denied = false;
    for _ in 0..4096 {
        match NativePath::from_path(&path) {
            Ok(value) => retained.push(value),
            Err(error) => {
                assert_eq!(error, Error::MemoryLock);
                denied = true;
                break;
            }
        }
    }
    assert!(denied);
    assert!(matches!(create_file(&path), Err(Error::MemoryLock)));
    assert!(!path.exists());
    assert_eq!(std::fs::read(&source).unwrap(), b"public source");
}
