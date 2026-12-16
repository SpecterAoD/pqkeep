//! DE: #129: Grenzfälle der ACL-Bewertung (tabellengesteuert, jedes System).
//! EN: #129: edge cases of the ACL evaluation (table-driven, every system).

use super::{Ace, AceKind, FileAccess, Trustee, evaluate, sid_fits};

const NONE: FileAccess = FileAccess {
    foreign_owner: false,
    others_read: false,
    others_write: false,
};
const READ: FileAccess = FileAccess {
    others_read: true,
    ..NONE
};
const WRITE: FileAccess = FileAccess {
    others_write: true,
    ..NONE
};
const BOTH: FileAccess = FileAccess {
    others_read: true,
    others_write: true,
    ..NONE
};

fn allow(mask: u32, trustee: Trustee) -> Ace {
    Ace {
        kind: AceKind::Allow,
        inherit_only: false,
        mask,
        trustee,
    }
}

fn other(mask: u32) -> FileAccess {
    evaluate(Trustee::Trusted, Some(&[allow(mask, Trustee::Other)]))
}

#[test]
fn empty_dacl_with_trusted_owner_is_private() {
    let access = evaluate(Trustee::Trusted, Some(&[]));
    assert_eq!(access, NONE);
    assert!(access.private());
}

#[test]
fn null_dacl_grants_everything() {
    assert_eq!(evaluate(Trustee::Trusted, None), BOTH);
    assert!(!evaluate(Trustee::Trusted, None).private());
}

#[test]
fn foreign_owner_is_never_private() {
    let access = evaluate(Trustee::Other, Some(&[]));
    assert!(access.foreign_owner);
    assert!(!access.private());
}

#[test]
fn trusted_entries_grant_nothing_to_others() {
    let dacl = [
        allow(0x001F_01FF, Trustee::Trusted),
        allow(0x1000_0000, Trustee::Trusted),
    ];
    assert_eq!(evaluate(Trustee::Trusted, Some(&dacl)), NONE);
}

#[test]
fn single_rights_map_to_read_or_write() {
    let cases = [
        (0x0000_0001, READ),  // FILE_READ_DATA
        (0x8000_0000, READ),  // GENERIC_READ
        (0x0012_0089, READ),  // FILE_GENERIC_READ (icacls R)
        (0x0000_0002, WRITE), // FILE_WRITE_DATA
        (0x0000_0004, WRITE), // FILE_APPEND_DATA
        (0x0001_0000, WRITE), // DELETE
        (0x4000_0000, WRITE), // GENERIC_WRITE
        (0x0004_0000, BOTH),  // WRITE_DAC
        (0x0008_0000, BOTH),  // WRITE_OWNER
        (0x1000_0000, BOTH),  // GENERIC_ALL
        (0x0200_0000, BOTH),  // MAXIMUM_ALLOWED
        (0x001F_01FF, BOTH),  // FILE_ALL_ACCESS (icacls F)
        (0x0013_01BF, BOTH),  // icacls M: modify includes read, write, delete
    ];
    for (mask, expected) in cases {
        assert_eq!(other(mask), expected, "{mask:#010x}");
    }
}

#[test]
fn metadata_only_rights_do_not_count() {
    // DE: READ_ATTRIBUTES | READ_EA | READ_CONTROL | SYNCHRONIZE: keine Daten, keine Änderung.
    // EN: READ_ATTRIBUTES | READ_EA | READ_CONTROL | SYNCHRONIZE: no data, no change.
    for mask in [
        0x0000_0080,
        0x0000_0008,
        0x0002_0000,
        0x0010_0000,
        0x0012_0088,
    ] {
        assert_eq!(other(mask), NONE, "{mask:#010x}");
    }
}

#[test]
fn inherit_only_and_deny_entries_grant_nothing() {
    let dacl = [
        Ace {
            inherit_only: true,
            ..allow(0x001F_01FF, Trustee::Other)
        },
        Ace {
            kind: AceKind::Deny,
            ..allow(0x001F_01FF, Trustee::Other)
        },
    ];
    assert_eq!(evaluate(Trustee::Trusted, Some(&dacl)), NONE);
}

#[test]
fn unknown_entries_fail_closed_even_when_trusted_or_inherit_only() {
    for (trustee, inherit_only) in [(Trustee::Trusted, true), (Trustee::Other, false)] {
        let ace = Ace {
            kind: AceKind::Unknown,
            inherit_only,
            mask: 0,
            trustee,
        };
        assert_eq!(evaluate(Trustee::Trusted, Some(&[ace])), BOTH);
    }
}

#[test]
fn later_entries_still_count_after_harmless_ones() {
    let dacl = [
        allow(0x001F_01FF, Trustee::Trusted),
        allow(0x0012_0088, Trustee::Other),
        allow(0x0000_0001, Trustee::Other),
    ];
    assert_eq!(evaluate(Trustee::Trusted, Some(&dacl)), READ);
}

#[test]
fn no_acls_is_open_but_not_foreign() {
    let no_acls = std::hint::black_box(FileAccess::NO_ACLS);
    assert!(!no_acls.private());
    assert_eq!(no_acls, BOTH);
}

#[test]
fn sid_must_fit_inside_the_ace() {
    // DE: SYSTEM-SID: 12 Byte → ACE mindestens 20. EN: SYSTEM SID: 12 bytes → ACE at least 20.
    assert!(sid_fits(20, 12));
    assert!(sid_fits(u16::MAX, 12));
    assert!(!sid_fits(19, 12));
    assert!(!sid_fits(16, 8 + 1));
    assert!(sid_fits(16, 8));
    assert!(!sid_fits(16, 7), "shorter than the smallest SID");
    assert!(!sid_fits(0, 0));
    assert!(!sid_fits(8, u32::MAX), "no overflow");
}
