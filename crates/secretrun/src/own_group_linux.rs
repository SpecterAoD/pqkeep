//! DE: Ist die primäre Gruppe des Prozesses eine private Benutzergruppe (UPG)? Dann ist ein für
//! diese Gruppe beschreibbarer eigener Ordner nicht „fremd beschreibbar“ (#338, umask 0002).
//! EN: Is the process's primary group a private user group (UPG)? Then an own directory writable
//! by that group is not "foreign-writable" (#338, umask 0002).
use std::ffi::CStr;
use std::io;

/// DE: `true`, wenn die effektive Gruppe keine Mitglieder außer dem eigenen Konto listet und
/// denselben Namen wie das Konto trägt. Andere Konten mit derselben primären Gruppe werden nicht
/// erkannt (unüblich bei UPG). Muss vor der Sandbox laufen (liest NSS, z. B. `/etc/group`).
/// EN: `true` if the effective group lists no members other than our own account and carries the
/// account's name. Other accounts with the same primary group are not detected (unusual with UPG).
/// Must run before the sandbox (reads NSS, e.g. `/etc/group`).
/// # Errors
/// DE/EN: Konto oder Gruppe nicht auflösbar / account or group cannot be resolved.
pub fn own_group_is_private() -> io::Result<bool> {
    // SAFETY: geteuid/getegid have no preconditions and cannot fail.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let user = user_name(uid)?;
    let (group, members) = group_entry(gid)?;
    Ok(group == user && members.iter().all(|m| *m == user))
}

const BUF: usize = 16 * 1024;

fn user_name(uid: libc::uid_t) -> io::Result<Vec<u8>> {
    let mut buf = vec![0 as libc::c_char; BUF];
    // SAFETY: passwd is plain old data; all-zero is a valid initial value for the out parameter.
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: all pointers are valid and exclusive for the call; buf outlives every use of the
    // returned strings below; getpwuid_r writes at most buf.len() bytes.
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            &raw mut entry,
            buf.as_mut_ptr(),
            buf.len(),
            &raw mut result,
        )
    };
    if rc != 0 || result.is_null() || entry.pw_name.is_null() {
        return Err(io::Error::from(io::ErrorKind::NotFound));
    }
    // SAFETY: pw_name points into buf and is NUL-terminated by getpwuid_r.
    Ok(unsafe { CStr::from_ptr(entry.pw_name) }.to_bytes().to_vec())
}

fn group_entry(gid: libc::gid_t) -> io::Result<(Vec<u8>, Vec<Vec<u8>>)> {
    let mut buf = vec![0 as libc::c_char; BUF];
    // SAFETY: group is plain old data; all-zero is a valid initial value for the out parameter.
    let mut entry: libc::group = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::group = std::ptr::null_mut();
    // SAFETY: as in user_name; getgrgid_r writes at most buf.len() bytes.
    let rc = unsafe {
        libc::getgrgid_r(
            gid,
            &raw mut entry,
            buf.as_mut_ptr(),
            buf.len(),
            &raw mut result,
        )
    };
    if rc != 0 || result.is_null() || entry.gr_name.is_null() {
        return Err(io::Error::from(io::ErrorKind::NotFound));
    }
    // SAFETY: gr_name points into buf and is NUL-terminated.
    let name = unsafe { CStr::from_ptr(entry.gr_name) }.to_bytes().to_vec();
    let mut members = Vec::new();
    let mut cursor = entry.gr_mem;
    // SAFETY: gr_mem is a NULL-terminated array of NUL-terminated strings inside buf.
    while !cursor.is_null() && !unsafe { *cursor }.is_null() {
        // SAFETY: *cursor is non-null and points to a NUL-terminated string inside buf.
        members.push(unsafe { CStr::from_ptr(*cursor) }.to_bytes().to_vec());
        // SAFETY: the array is NULL-terminated, so advancing stays within it.
        cursor = unsafe { cursor.add(1) };
    }
    Ok((name, members))
}

#[cfg(test)]
#[path = "own_group_linux_tests.rs"]
mod tests;
