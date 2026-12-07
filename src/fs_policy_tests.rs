//! DE: Entscheidung „fremd beschreibbar“ (#338). EN: "Foreign-writable" decision (#338).
use super::{DirFacts, Me, foreign_writable};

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
