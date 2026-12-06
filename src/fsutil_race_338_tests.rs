//! DE: Berechtigungsfehler dürfen nicht als fehlende Fähigkeiten gelten.
//! EN: Permission errors must not be treated as missing capabilities.
#![allow(clippy::unwrap_used)]

use std::{fs, io::ErrorKind, os::unix::fs::PermissionsExt};

#[test]
fn race_338_unnamed_open_propagates_denial() {
    let dir = tempfile::tempdir().unwrap();
    let pseudo = dir.path().join("temp");
    let parent = crate::fs_parent::Parent::open(&pseudo).unwrap();
    assert!(
        super::open_unnamed_at(&parent, &pseudo).unwrap().is_some(),
        "O_TMPFILE control"
    );
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
    let error = match super::open_unnamed_at(&parent, &pseudo) {
        Err(e) => Some(e.kind()),
        Ok(_) => None,
    };
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(error, Some(ErrorKind::PermissionDenied));
}

#[test]
fn race_338_link_propagates_denial() {
    let dir = tempfile::tempdir().unwrap();
    let file = fs::File::create(dir.path().join("source")).unwrap();
    let parent = crate::fs_parent::Parent::open(&dir.path().join("control")).unwrap();
    parent.link(&file, &dir.path().join("control")).unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
    let result = parent.link(&file, &dir.path().join("target"));
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
}

// DE: Fehlerklassen des Commit-Pfads mit injizierten Fehlern prüfen.
// EN: Check publication error classification with injected failures.
#[test]
fn fault_338_named_fallback_requires_explicit_unsupported_error() {
    use crate::fault_fixture_tests::plan;
    use crate::fault_io_tests::{Action, Failure, Point, Scope};
    use crate::prepared_file::PreparedFile;
    use std::io::Write;

    for (link, rename, strict, expected) in [
        (libc::EPERM, None, false, Some(libc::EPERM)),
        (libc::EDQUOT, None, false, Some(libc::EDQUOT)),
        (libc::ENOSPC, None, false, Some(libc::ENOSPC)),
        (libc::EIO, None, false, Some(libc::EIO)),
        (libc::EOPNOTSUPP, None, true, Some(libc::EOPNOTSUPP)),
        (
            libc::EOPNOTSUPP,
            Some(libc::ENOSYS),
            false,
            Some(libc::ENOSYS),
        ),
        (libc::EOPNOTSUPP, None, false, None),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let temp = dir.path().join("stage");
        let target = dir.path().join("target");
        let (prepared, mut writer) = PreparedFile::named(&temp, &target, false).unwrap();
        writer.write_all(b"prepared").unwrap();
        writer.sync_all().unwrap();
        drop(writer);

        let mut plans = vec![plan(Point::BeforeHardLink, Action::Fail(Failure::Os(link)))];
        if let Some(error) = rename {
            plans.push(plan(Point::BeforeRename, Action::Fail(Failure::Os(error))));
        }
        let scope = Scope::sequence(dir.path(), plans);
        let result = prepared.commit(strict);
        let trace = scope.finish();
        assert_eq!(
            trace.contains(&Point::BeforeRename),
            link == libc::EOPNOTSUPP && !strict
        );
        if let Some(code) = expected {
            assert_eq!(result.unwrap_err().raw_os_error(), Some(code));
            assert!(!target.exists());
        } else {
            result.unwrap();
            assert_eq!(fs::read(&target).unwrap(), b"prepared");
        }
        assert!(!temp.exists());
    }
}
