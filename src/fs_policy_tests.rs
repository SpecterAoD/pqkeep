//! DE: Entscheidung „fremd beschreibbar“ (#338). EN: "Foreign-writable" decision (#338).
use super::{DirFacts, Me, foreign_creatable, foreign_writable};

const ME: Me = Me {
    uid: 1000,
    gid: 1000,
    group_private: true,
};

fn dir(owner: u32, group: u32, mode: u32) -> DirFacts {
    DirFacts {
        owner,
        group,
        mode,
        acl: false,
    }
}

#[test]
fn own_private_directories_are_not_foreign_writable() {
    assert!(!foreign_writable(dir(1000, 1000, 0o700), ME));
    assert!(!foreign_writable(dir(1000, 1000, 0o755), ME));
    // DE: umask 0002 mit eigener privater Gruppe (#432-Regression). EN: umask 0002, own private group.
    assert!(!foreign_writable(dir(1000, 1000, 0o775), ME));
}

#[test]
fn group_writable_by_a_shared_group_is_foreign_writable() {
    assert!(foreign_writable(dir(1000, 100, 0o775), ME));
    let shared = Me {
        group_private: false,
        ..ME
    };
    assert!(foreign_writable(dir(1000, 1000, 0o775), shared));
}

#[test]
fn world_writable_without_sticky_bit_is_foreign_writable() {
    assert!(foreign_writable(dir(1000, 1000, 0o777), ME));
    assert!(foreign_writable(dir(0, 0, 0o777), ME));
}

#[test]
fn sticky_directories_of_root_or_us_are_not_foreign_writable() {
    assert!(!foreign_writable(dir(0, 0, 0o1777), ME));
    assert!(!foreign_writable(dir(1000, 100, 0o1777), ME));
}

#[test]
fn sticky_directories_still_let_others_create_names() {
    // DE: Für „prüfen, dann umbenennen“ zählt das Sticky-Bit nicht (CodeRabbit #440).
    // EN: For "check, then rename" the sticky bit does not count (CodeRabbit #440).
    assert!(foreign_creatable(dir(0, 0, 0o1777), ME));
    assert!(foreign_creatable(dir(1000, 1000, 0o1777), ME));
    assert!(foreign_creatable(dir(1000, 100, 0o1770), ME));
    assert!(!foreign_creatable(dir(1000, 1000, 0o1700), ME));
    assert!(!foreign_creatable(dir(1000, 1000, 0o1775), ME));
    assert!(!foreign_creatable(dir(0, 0, 0o755), ME));
    assert!(foreign_creatable(dir(1001, 1001, 0o700), ME));
}

#[test]
fn directories_of_other_accounts_are_foreign_writable() {
    // DE: Der Eigentümer kann Einträge umbenennen, auch mit Sticky-Bit. EN: The owner can rename entries.
    assert!(foreign_writable(dir(1001, 1001, 0o1777), ME));
    assert!(foreign_writable(dir(1001, 1001, 0o755), ME));
}

#[test]
fn an_access_acl_removes_the_private_group_exception() {
    let with_acl = DirFacts {
        acl: true,
        ..dir(1000, 1000, 0o775)
    };
    assert!(foreign_writable(with_acl, ME));
    let read_only_mask = DirFacts {
        acl: true,
        ..dir(1000, 1000, 0o755)
    };
    assert!(!foreign_writable(read_only_mask, ME));
}

#[test]
fn unprotected_target_policy_requires_an_explicit_thread_local_choice() {
    assert!(super::require_protection(false).is_err());
    assert!(!super::allow_unprotected_target(true));
    assert!(super::require_protection(false).is_ok());
    assert!(super::allow_unprotected_target(false));
    assert!(super::require_protection(false).is_err());
    assert!(super::require_protection(true).is_ok());
}

#[cfg(windows)]
#[test]
fn only_the_private_acl_refusal_maps_to_readable_by_others() {
    let unprotected = std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        pqkeep_platform::UnprotectedTarget,
    );
    assert!(matches!(
        super::map_private_file_error(unprotected),
        crate::Error::InvalidInput {
            field: "readable_by_others"
        }
    ));
    let ordinary_denial = std::io::Error::from_raw_os_error(5);
    assert!(!matches!(
        super::map_private_file_error(ordinary_denial),
        crate::Error::InvalidInput {
            field: "readable_by_others"
        }
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn a_fifo_as_parent_does_not_block() {
    // DE: Ohne O_DIRECTORY hinge das Öffnen ohne Schreiber (#434-Review). EN: Without O_DIRECTORY it hangs.
    let root = tempfile::tempdir().unwrap();
    let fifo = root.path().join("fifo");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(super::ensure_unshared_parent(&fifo.join("key")).is_err());
    });
    let refused = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("blocked on the FIFO");
    assert!(refused);
}
