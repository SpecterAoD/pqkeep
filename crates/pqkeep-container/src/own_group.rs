//! Is the primary group of an account a private user group (UPG)? Then an own directory writable by that
//! group is not "foreign-writable" (#338, umask 0002).
use std::io;

use nix::unistd::{Gid, Group, Uid, User};

/// `true` if group `gid` lists no members other than account `uid` and carries the
/// account's name. Other accounts with the same primary group are not detected (unusual with UPG).
/// Reads NSS, e.g. `/etc/group`.
///
/// # Errors
/// Account or group cannot be resolved.
pub(crate) fn group_is_private(uid: u32, gid: u32) -> io::Result<bool> {
    let missing = || io::Error::from(io::ErrorKind::NotFound);
    let user = User::from_uid(Uid::from_raw(uid))?.ok_or_else(missing)?;
    let group = Group::from_gid(Gid::from_raw(gid))?.ok_or_else(missing)?;
    Ok(is_private(&user.name, &group.name, &group.mem))
}

/// `nix` decodes names lossily, so different non-UTF-8 names can look the same. A name with a
/// replacement character therefore never matches (fail closed).
fn is_private(user: &str, group: &str, members: &[String]) -> bool {
    !user.is_empty()
        && !user.contains(char::REPLACEMENT_CHARACTER)
        && group == user
        && members.iter().all(|member| member == user)
}

#[cfg(test)]
#[path = "own_group_tests.rs"]
mod tests;
