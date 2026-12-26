//! Foreign-writable target directories (#338). Named staging files and replacing a target work by name;
//! in a directory where other accounts can rename or replace entries this would be attackable. There
//! the operation is refused before anything is created. Unnamed outputs (`O_TMPFILE`) remain
//! protected by their handle.

use std::cell::Cell;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::Result;

thread_local! {
    static ALLOW_UNPROTECTED_TARGET: Cell<bool> = const { Cell::new(false) };
}

/// Explicitly permits outputs without effective file permissions on this thread only (#412).
/// The returned previous state can be restored by the caller. Every local account and anyone
/// holding the medium may then read the output.
#[must_use]
pub fn allow_unprotected_target(allow: bool) -> bool {
    ALLOW_UNPROTECTED_TARGET.with(|flag| flag.replace(allow))
}

pub(crate) fn unprotected_allowed() -> bool {
    ALLOW_UNPROTECTED_TARGET.with(Cell::get)
}

fn require_protection(protected: bool) -> Result<()> {
    if protected || unprotected_allowed() {
        Ok(())
    } else {
        Err(crate::Error::InvalidInput {
            field: "readable_by_others",
        })
    }
}

fn me() -> Me {
    static ME: std::sync::OnceLock<Me> = std::sync::OnceLock::new();
    *ME.get_or_init(|| {
        let uid = rustix::process::geteuid().as_raw();
        let gid = rustix::process::getegid().as_raw();
        Me {
            uid,
            gid,
            // Unknown → not private (fail closed).
            group_private: crate::own_group::group_is_private(uid, gid).unwrap_or(false),
        }
    })
}

/// Permissions and ownership of a directory.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DirFacts {
    pub owner: u32,
    pub group: u32,
    pub mode: u32,
    /// Extended access ACL present (the group bits then only show the mask).
    pub acl: bool,
}

/// Our own account.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Me {
    pub uid: u32,
    pub gid: u32,
    pub group_private: bool,
}

/// Can other accounts create, rename or replace entries in the directory? The owner must be our
/// account or root; without the sticky bit neither "others" nor a non-private group may write. With
/// the sticky bit others can neither rename nor replace our entries.
pub(crate) fn foreign_writable(dir: DirFacts, me: Me) -> bool {
    let trusted_owner = dir.owner == me.uid || dir.owner == 0;
    let sticky = dir.mode & 0o1000 != 0;
    let others = dir.mode & 0o002 != 0;
    // With an ACL the mask may grant named accounts write access → no
    // private-group exception.
    let group = dir.mode & 0o020 != 0 && !(dir.group == me.gid && me.group_private && !dir.acl);
    !trusted_owner || (!sticky && (others || group))
}

/// Can other accounts create new entries in the directory? Like [`foreign_writable`], but
/// without the sticky-bit exception: it protects existing entries, not free names. Needed for
/// "check, then rename" – in our own sticky directory a target created by others would be
/// replaced (review #440).
pub(crate) fn foreign_creatable(dir: DirFacts, me: Me) -> bool {
    let without_sticky = DirFacts {
        mode: dir.mode & !0o1000,
        ..dir
    };
    foreign_writable(without_sticky, me)
}

/// Marker for I/O helpers that only return `io::Result`; becomes `shared_directory`.
#[derive(Debug)]
pub(crate) struct SharedDirectory;

impl std::fmt::Display for SharedDirectory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("shared_directory")
    }
}

impl std::error::Error for SharedDirectory {}

/// Linux: other accounts must not be able to create entries in the directory of `path` (not
/// even with the sticky bit), else `PermissionDenied` with [`SharedDirectory`]. For `io::Result`
/// helpers.
pub(crate) fn ensure_no_foreign_names_io(path: &Path) -> std::io::Result<()> {
    if foreign_creatable(facts_of(parent_of(path))?, me()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            SharedDirectory,
        ));
    }
    Ok(())
}

/// Directory of `path`; for a bare name the current one.
pub(crate) fn parent_of(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// A secret output (plaintext, key) must not be readable by anyone else. `0600` does not apply
/// everywhere: on FAT the mount options (`fmask`/`dmask`) decide. The created object is checked
/// before anything secret goes in, else [`crate::Error::InvalidInput`] (`readable_by_others`) (#440).
///
/// # Errors
/// See above.
pub fn ensure_private(meta: &std::fs::Metadata) -> Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    let mode = crate::test_support::switches::masked(meta.mode(), meta.is_dir());
    #[cfg(not(any(test, feature = "test-support")))]
    let mode = meta.mode();
    require_protection(mode.trailing_zeros() >= 6)
}

/// The directory of `path` must not be foreign-writable, else [`crate::Error::InvalidInput`]
/// (`shared_directory`).
pub(crate) fn ensure_unshared_parent(path: &Path) -> Result<()> {
    if foreign_writable(facts_of(parent_of(path))?, me()) {
        return Err(crate::Error::InvalidInput {
            field: "shared_directory",
        });
    }
    Ok(())
}

/// Linux: mode, ownership and ACL of a directory.
pub(crate) fn facts_of(dir: &Path) -> std::io::Result<DirFacts> {
    let meta = std::fs::metadata(dir)?;
    if !meta.is_dir() {
        return Err(std::io::ErrorKind::NotADirectory.into());
    }
    Ok(DirFacts {
        owner: meta.uid(),
        group: meta.gid(),
        mode: meta.mode(),
        acl: has_access_acl(dir),
    })
}

/// Linux: does the directory have an access ACL? Unclear errors count as "yes" (fail closed).
fn has_access_acl(dir: &Path) -> bool {
    use std::os::unix::fs::OpenOptionsExt;
    // O_DIRECTORY: a FIFO at this place does not block the open (#434).
    let Ok(handle) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(dir)
    else {
        return true;
    };
    handle_has_access_acl(&handle)
}

fn handle_has_access_acl(handle: &std::fs::File) -> bool {
    match rustix::fs::fgetxattr_query(handle, "system.posix_acl_access") {
        Ok(len) => len > 0,
        Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP) => false,
        Err(_) => true,
    }
}

#[cfg(test)]
#[path = "fs_policy_tests.rs"]
mod tests;
