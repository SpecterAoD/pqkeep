//! Cross-check the lookup with `id`/`getent`.
#![allow(clippy::unwrap_used)]

use super::{group_is_private, is_private};

fn run(cmd: &str, args: &[&str]) -> String {
    let out = std::process::Command::new(cmd).args(args).output().unwrap();
    assert!(out.status.success(), "{cmd} {args:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

#[test]
fn private_group_matches_getent() {
    let user = run("id", &["-un"]);
    let gid = run("id", &["-g"]);
    // name:password:gid:members
    let line = run("getent", &["group", &gid]);
    let fields: Vec<&str> = line.split(':').collect();
    let members: Vec<&str> = fields[3].split(',').filter(|m| !m.is_empty()).collect();
    let expected = fields[0] == user && members.iter().all(|m| *m == user);
    let uid = rustix::process::geteuid().as_raw();
    let gid = rustix::process::getegid().as_raw();
    assert_eq!(group_is_private(uid, gid).unwrap(), expected, "{line}");
}

/// Independent of the group the tests run with.
#[test]
fn the_group_of_another_account_is_not_private() {
    assert!(group_is_private(0, 0).unwrap(), "control: root's own group");
    let daemon = 1;
    assert!(!group_is_private(0, daemon).unwrap());
    assert!(!group_is_private(daemon, 0).unwrap());
    assert!(
        group_is_private(u32::MAX - 1, 0).is_err(),
        "no such account"
    );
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
