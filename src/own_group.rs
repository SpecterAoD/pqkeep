//! Is the process's primary group a private user group (UPG)? Then an own directory writable by that
//! group is not "foreign-writable" (#338, umask 0002).
use std::io;

use nix::unistd::{Group, User, getegid, geteuid};

/// `true` if the effective group lists no members other than our own account and carries the
/// account's name. Other accounts with the same primary group are not detected (unusual with UPG).
/// Must run before the sandbox (reads NSS, e.g. `/etc/group`).
///
/// # Errors
/// Account or group cannot be resolved.
pub(crate) fn own_group_is_private() -> io::Result<bool> {
    let missing = || io::Error::from(io::ErrorKind::NotFound);
    let user = User::from_uid(geteuid())?.ok_or_else(missing)?;
    let group = Group::from_gid(getegid())?.ok_or_else(missing)?;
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
