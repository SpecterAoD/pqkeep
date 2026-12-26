//! Cross-check the lookup with `id`/`getent`.
#![allow(clippy::unwrap_used)]

use super::{group_is_private, is_private};

/// Entry of `id` in the account database, split into fields; `None` if there is none.
fn getent(database: &str, id: u32) -> Option<Vec<String>> {
    let out = std::process::Command::new("getent")
        .args([database, &id.to_string()])
        .output()
        .unwrap();
    let line = String::from_utf8(out.stdout).unwrap();
    let fields = line.trim_end().split(':').map(str::to_owned).collect();
    out.status.success().then_some(fields)
}

fn expected(uid: u32, gid: u32) -> bool {
    let user = getent("passwd", uid).unwrap()[0].clone();
    // name:password:gid:members
    let group = getent("group", gid).unwrap();
    let mut members = group[3].split(',').filter(|member| !member.is_empty());
    group[0] == user && members.all(|member| member == user)
}

#[test]
fn private_group_matches_getent() {
    let uid = rustix::process::geteuid().as_raw();
    let gid = rustix::process::getegid().as_raw();
    assert_eq!(group_is_private(uid, gid).unwrap(), expected(uid, gid));
}

/// Independent of the group the tests run with: two groups cannot both have the name of the account.
#[test]
fn the_group_of_another_account_is_not_private() {
    let uid = rustix::process::geteuid().as_raw();
    let groups: Vec<u32> = (0..1000)
        .filter(|gid| getent("group", *gid).is_some())
        .take(2)
        .collect();
    assert_eq!(groups.len(), 2, "control: two groups to compare");
    let private = groups.iter().map(|gid| {
        let private = group_is_private(uid, *gid).unwrap();
        assert_eq!(private, expected(uid, *gid), "group {gid}");
        private
    });
    assert!(private.filter(|private| *private).count() < 2);
}

#[test]
fn an_unknown_account_or_group_is_an_error() {
    let unknown = |database| {
        (1..u32::MAX)
            .rev()
            .find(|id| getent(database, *id).is_none())
            .unwrap()
    };
    let gid = rustix::process::getegid().as_raw();
    assert!(group_is_private(unknown("passwd"), gid).is_err());
    let uid = rustix::process::geteuid().as_raw();
    assert!(group_is_private(uid, unknown("group")).is_err());
}

#[test]
fn only_our_own_name_counts_as_private() {
    let members = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
    assert!(is_private("anna", "anna", &[]));
    assert!(is_private("anna", "anna", &members(&["anna"])));
    assert!(!is_private("anna", "users", &[]));
    assert!(!is_private("anna", "anna", &members(&["anna", "bert"])));
    assert!(!is_private("", "", &[]));
}

/// Two different non-UTF-8 names decode to the same text and must not be taken for the same account.
#[test]
fn names_that_are_not_utf8_never_count_as_private() {
    let (one, other) = (
        String::from_utf8_lossy(b"a\xff"),
        String::from_utf8_lossy(b"a\xfe"),
    );
    assert_eq!(one, other, "precondition: decoding hides the difference");
    assert!(!is_private(&one, &other, &[]));
    assert!(!is_private(&one, &one, &[other.into_owned()]));
}
