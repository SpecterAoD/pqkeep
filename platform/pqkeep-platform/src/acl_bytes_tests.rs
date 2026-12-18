//! DE: #129: Selbstrelative Deskriptoren aus Bytes, inklusive beschädigter Daten.
//! EN: #129: self-relative descriptors from bytes, including corrupt data.

use super::{ADMINISTRATORS, OWNER_RIGHTS, SYSTEM, access, limited, owner, sid_at};
use crate::acl_policy::FileAccess;

/// DE: Eigenes Konto (S-1-5-21-1-2-3-1001). EN: Own account.
const ME: &[u8] = &[
    1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xE9, 3, 0, 0,
];
/// DE/EN: Everyone (S-1-1-0).
const EVERYONE: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
/// DE/EN: BUILTIN\Users (S-1-5-32-545).
const USERS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 2, 0, 0];

const PRIVATE: FileAccess = FileAccess {
    foreign_owner: false,
    others_read: false,
    others_write: false,
};

fn ace(ace_type: u8, flags: u8, mask: u32, sid: &[u8]) -> Vec<u8> {
    let size = u16::try_from(8 + sid.len()).unwrap();
    let mut out = vec![ace_type, flags];
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&mask.to_le_bytes());
    out.extend_from_slice(sid);
    out
}

fn acl(aces: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = aces.concat();
    let size = u16::try_from(8 + body.len()).unwrap();
    let count = u16::try_from(aces.len()).unwrap();
    let mut out = vec![2, 0];
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&body);
    out
}

/// DE: Kopf (20 Byte), dann Eigentümer, dann DACL (falls vorhanden). EN: Header, owner, then DACL.
fn descriptor(owner: &[u8], dacl: Option<&[u8]>) -> Vec<u8> {
    let control: u16 = 0x8000 | if dacl.is_some() { 0x0004 } else { 0 };
    let owner_at = 20u32;
    let dacl_at = dacl.map_or(0, |_| owner_at + u32::try_from(owner.len()).unwrap());
    let mut out = vec![1, 0];
    out.extend_from_slice(&control.to_le_bytes());
    for value in [owner_at, 0, 0, dacl_at] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out.extend_from_slice(owner);
    if let Some(dacl) = dacl {
        out.extend_from_slice(dacl);
    }
    out
}

fn with_dacl(owner: &[u8], aces: &[Vec<u8>]) -> Option<FileAccess> {
    access(&descriptor(owner, Some(&acl(aces))), &[ME])
}

#[test]
fn inherited_profile_acl_is_private() {
    let aces = [
        ace(0, 0x10, 0x001F_01FF, SYSTEM),
        ace(0, 0x10, 0x001F_01FF, ADMINISTRATORS),
        ace(0, 0x10, 0x001F_01FF, ME),
        ace(0, 0, 0x001F_01FF, OWNER_RIGHTS),
    ];
    assert_eq!(with_dacl(ME, &aces), Some(PRIVATE));
    assert_eq!(with_dacl(SYSTEM, &aces), Some(PRIVATE));
    assert_eq!(with_dacl(ADMINISTRATORS, &aces), Some(PRIVATE));
}

#[test]
fn grants_and_owners_of_others_are_reported() {
    let read = with_dacl(ME, &[ace(0, 0, 0x0012_0089, EVERYONE)]).unwrap();
    assert!(read.others_read && !read.others_write && !read.foreign_owner);
    let write = with_dacl(ME, &[ace(0, 0, 0x0000_0002, USERS)]).unwrap();
    assert!(!write.others_read && write.others_write);
    let foreign = with_dacl(USERS, &[]).unwrap();
    assert!(foreign.foreign_owner && !foreign.others_read);
}

#[test]
fn deny_inherit_only_and_unknown_entries() {
    let ignored = [
        ace(1, 0, 0x001F_01FF, EVERYONE),
        ace(0, 0x08, 0x001F_01FF, EVERYONE),
    ];
    assert_eq!(with_dacl(ME, &ignored), Some(PRIVATE));
    for denied in [6, 10, 12] {
        assert_eq!(
            with_dacl(ME, &[ace(denied, 0, 0, ME)]),
            Some(PRIVATE),
            "{denied}"
        );
    }
    for unknown in [5, 9, 11, 17] {
        let open = with_dacl(ME, &[ace(unknown, 0, 0, ME)]).unwrap();
        assert!(open.others_read && open.others_write, "{unknown}");
    }
}

#[test]
fn null_dacl_grants_everything() {
    let open = access(&descriptor(ME, None), &[ME]).unwrap();
    assert!(open.others_read && open.others_write && !open.foreign_owner);
    // DE: DACL-Flag gesetzt, aber Offset 0 = NULL-DACL. EN: Present flag with offset 0 = NULL DACL.
    let mut bytes = descriptor(ME, None);
    bytes[2] |= 0x04;
    assert!(access(&bytes, &[ME]).unwrap().others_write);
}

#[test]
fn own_sids_come_from_the_caller() {
    let aces = [ace(0, 0, 0x001F_01FF, ME)];
    assert!(with_dacl(ME, &aces).unwrap().private());
    let stranger = access(&descriptor(ME, Some(&acl(&aces))), &[USERS]).unwrap();
    assert!(stranger.foreign_owner && stranger.others_read && stranger.others_write);
}

#[test]
fn corrupt_descriptors_are_rejected() {
    let good = descriptor(ME, Some(&acl(&[ace(0, 0, 1, EVERYONE)])));
    assert!(access(&good, &[ME]).is_some(), "positive control");
    for cut in 0..good.len() {
        assert_eq!(access(&good[..cut], &[ME]), None, "truncated at {cut}");
    }
    let mut revision = good.clone();
    revision[0] = 2;
    let mut absolute = good.clone();
    absolute[3] &= 0x7F;
    let mut no_owner = good.clone();
    no_owner[4..8].copy_from_slice(&0u32.to_le_bytes());
    let mut far_owner = good.clone();
    far_owner[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    for (name, bytes) in [
        ("revision", revision),
        ("absolute", absolute),
        ("no owner", no_owner),
        ("far owner", far_owner),
    ] {
        assert_eq!(access(&bytes, &[ME]), None, "{name}");
    }
}

#[test]
fn corrupt_aces_are_rejected() {
    let dacl_at = 20 + ME.len();
    let good = descriptor(ME, Some(&acl(&[ace(0, 0, 1, EVERYONE)])));
    let ace_size = dacl_at + 8 + 2;
    for size in [0u16, 3, 6, 200] {
        let mut bytes = good.clone();
        bytes[ace_size..ace_size + 2].copy_from_slice(&size.to_le_bytes());
        assert_eq!(access(&bytes, &[ME]), None, "ace size {size}");
    }
    let mut count = good.clone();
    count[dacl_at + 4] = 2;
    assert_eq!(access(&count, &[ME]), None, "more ACEs than bytes");
    let mut oversized_acl = good.clone();
    oversized_acl[dacl_at + 2..dacl_at + 4].copy_from_slice(&u16::MAX.to_le_bytes());
    assert_eq!(
        access(&oversized_acl, &[ME]),
        None,
        "ACL larger than descriptor"
    );
    let mut sid_count = good;
    sid_count[dacl_at + 8 + 8 + 1] = 3;
    assert_eq!(access(&sid_count, &[ME]), None, "SID longer than its ACE");
}

#[test]
fn sid_bounds() {
    assert_eq!(sid_at(SYSTEM, 0), Some(SYSTEM));
    assert_eq!(sid_at(&SYSTEM[..11], 0), None);
    assert_eq!(
        sid_at(&[2, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0], 0),
        None,
        "revision"
    );
    let mut sixteen = vec![1, 16, 0, 0, 0, 0, 0, 5];
    sixteen.resize(8 + 64, 0);
    assert_eq!(sid_at(&sixteen, 0), None, "more than 15 sub-authorities");
    assert_eq!(sid_at(SYSTEM, usize::MAX - 1), None);
}

#[test]
fn dacl_offset_without_present_flag_is_a_null_dacl() {
    let mut bytes = descriptor(ME, Some(&acl(&[ace(0, 0, 0x001F_01FF, ME)])));
    assert!(access(&bytes, &[ME]).unwrap().private(), "positive control");
    bytes[2] &= !0x04;
    let open = access(&bytes, &[ME]).unwrap();
    assert!(open.others_read && open.others_write);
}

#[test]
fn every_ace_needs_header_mask_and_smallest_sid() {
    // DE: Deny-ACE mit Größe 12 (zu klein) und 16 (genau passend). EN: Deny ACE sized 12 (too small) and 16.
    let dacl_at = 20 + ME.len();
    for (size, ok) in [(12u16, false), (16, true)] {
        let mut deny = ace(1, 0, 0, &SYSTEM[..8]);
        deny.resize(usize::from(size), 0);
        deny[2..4].copy_from_slice(&size.to_le_bytes());
        let bytes = descriptor(ME, Some(&acl(&[deny])));
        assert_eq!(bytes.len(), dacl_at + 8 + usize::from(size));
        assert_eq!(access(&bytes, &[ME]).is_some(), ok, "size {size}");
    }
}

#[test]
fn sid_with_fifteen_sub_authorities_is_the_maximum() {
    let mut fifteen = vec![1, 15, 0, 0, 0, 0, 0, 5];
    fifteen.resize(8 + 60, 7);
    assert_eq!(sid_at(&fifteen, 0), Some(&fifteen[..]));
    let read = with_dacl(ME, &[ace(0, 0, 1, &fifteen)]).unwrap();
    assert!(read.others_read);
}

#[test]
fn owner_is_read_without_the_dacl() {
    assert_eq!(owner(&descriptor(ME, None)), Some(ME));
    assert_eq!(owner(&descriptor(USERS, Some(&acl(&[])))), Some(USERS));
    let mut no_owner = descriptor(ME, None);
    no_owner[4..8].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(owner(&no_owner), None);
    let mut absolute = descriptor(ME, None);
    absolute[3] &= 0x7F;
    assert_eq!(owner(&absolute), None);
}

/// DE: Prozess-DACL (#149): nur `SYNCHRONIZE | QUERY_LIMITED | TERMINATE` für andere als SYSTEM.
/// EN: Process DACL (#149): only `SYNCHRONIZE | QUERY_LIMITED | TERMINATE` for anyone but SYSTEM.
const LIMITED: u32 = 0x0010_1001;

fn protected(owner: &[u8], aces: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = descriptor(owner, Some(&acl(aces)));
    bytes[3] |= 0x10;
    bytes
}

#[test]
fn limited_dacl_grants_nobody_more_than_allowed() {
    let good = [
        ace(0, 0, LIMITED, OWNER_RIGHTS),
        ace(0, 0, LIMITED, ME),
        ace(0, 0, 0x001F_FFFF, SYSTEM),
    ];
    assert_eq!(
        limited(&protected(ME, &good), &[SYSTEM], LIMITED),
        Some(true)
    );
    assert_eq!(
        limited(&protected(ME, &good), &[], LIMITED),
        Some(false),
        "SYSTEM not exempt"
    );
    for extra in [0x0010, 0x0004_0000, 0x1000_0000, 0x0000_1002] {
        let wider = [ace(0, 0, extra, ME)];
        assert_eq!(
            limited(&protected(ME, &wider), &[SYSTEM], LIMITED),
            Some(false),
            "{extra:#x}"
        );
    }
    let ignored = [
        ace(0, 0, LIMITED, OWNER_RIGHTS),
        ace(1, 0, 0x001F_FFFF, ME),
        ace(0, 0x08, 0x001F_FFFF, ME),
    ];
    assert_eq!(
        limited(&protected(ME, &ignored), &[SYSTEM], LIMITED),
        Some(true)
    );
    let unknown = [ace(5, 0, 0, ME)];
    assert_eq!(
        limited(&protected(ME, &unknown), &[SYSTEM], LIMITED),
        Some(false)
    );
}

#[test]
fn limited_needs_a_present_dacl_but_not_the_protected_flag() {
    let good = [ace(0, 0, LIMITED, OWNER_RIGHTS), ace(0, 0, LIMITED, ME)];
    // DE: Neue Threads erhalten die Standard-DACL ohne Schutzkennzeichen. EN: New threads get the
    // default DACL without the protected flag.
    let unprotected = descriptor(ME, Some(&acl(&good)));
    assert_eq!(
        limited(&unprotected, &[SYSTEM], LIMITED),
        Some(true),
        "default DACL"
    );
    let mut null = descriptor(ME, None);
    null[3] |= 0x10;
    assert_eq!(limited(&null, &[SYSTEM], LIMITED), Some(false), "NULL DACL");
    null[2] |= 0x04;
    assert_eq!(
        limited(&null, &[SYSTEM], LIMITED),
        Some(false),
        "present flag, offset 0"
    );
    let mut absolute = protected(ME, &good);
    absolute[3] &= 0x7F;
    assert_eq!(limited(&absolute, &[SYSTEM], LIMITED), None);
    let bytes = protected(ME, &good);
    assert_eq!(limited(&bytes[..bytes.len() - 1], &[SYSTEM], LIMITED), None);
}

/// DE: Codex-Fund #473: Ohne OWNER-RIGHTS-Eintrag behält der Eigentümer implizit `WRITE_DAC` und kann die
/// Liste zurücksetzen – eine leere oder nur eingeschränkte Liste ist daher nicht „limited“.
/// EN: Codex finding #473: without an OWNER RIGHTS entry the owner keeps implicit `WRITE_DAC` and can reset
/// the list – an empty or merely restricted list is therefore not "limited".
#[test]
fn dacl_without_owner_rights_is_not_limited() {
    assert_eq!(
        limited(&protected(ME, &[]), &[SYSTEM], LIMITED),
        Some(false),
        "empty DACL"
    );
    let no_owner_rights = [ace(0, 0, LIMITED, ME), ace(0, 0, 0x001F_FFFF, SYSTEM)];
    assert_eq!(
        limited(&protected(ME, &no_owner_rights), &[SYSTEM], LIMITED),
        Some(false)
    );
    // DE: Ein nur vererbbarer OWNER-RIGHTS-Eintrag wirkt nicht auf das Objekt selbst.
    // EN: An inherit-only OWNER RIGHTS entry does not apply to the object itself.
    let inherit_only = [ace(0, 0x08, LIMITED, OWNER_RIGHTS), ace(0, 0, LIMITED, ME)];
    assert_eq!(
        limited(&protected(ME, &inherit_only), &[SYSTEM], LIMITED),
        Some(false)
    );
    let with_owner_rights = [ace(0, 0, LIMITED, OWNER_RIGHTS), ace(0, 0, LIMITED, ME)];
    assert_eq!(
        limited(&protected(ME, &with_owner_rights), &[SYSTEM], LIMITED),
        Some(true)
    );
}
