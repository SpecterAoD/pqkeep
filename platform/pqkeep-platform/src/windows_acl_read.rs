//! DE: Holt Eigentümer und DACL einer offenen Datei als selbstrelativen Deskriptor in einen eigenen Puffer
//! und bewertet ihn ohne Zeiger mit [`crate::acl_bytes`] (#129). Jeder Win32-Fehler und jeder beschädigte
//! Deskriptor ist ein Fehler, nie „privat“ (fail-closed).
//! EN: Copies owner and DACL of an open file as a self-relative descriptor into an owned buffer and
//! evaluates it pointer-free with [`crate::acl_bytes`] (#129). Every Win32 error and every corrupt
//! descriptor is an error, never "private" (fail closed).

use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetKernelObjectSecurity, GetTokenInformation,
    OWNER_SECURITY_INFORMATION, TOKEN_INFORMATION_CLASS, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER,
    TokenOwner, TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::acl_bytes::{access, owner, sid_at};
use crate::acl_policy::FileAccess;
use crate::windows_fs::{check, persistent_acls, size_u32};

/// DE: Was andere Konten mit der offenen Datei tun können. Datenträger ohne dauerhafte ACLs (FAT)
/// liefern [`FileAccess::NO_ACLS`].
/// EN: What other accounts can do with the open file. Volumes without persistent ACLs (FAT) yield
/// [`FileAccess::NO_ACLS`].
/// # Errors
/// DE/EN: Win32-Fehler oder beschädigter Deskriptor / Win32 error or corrupt descriptor.
pub fn file_access(file: &File) -> io::Result<FileAccess> {
    if !persistent_acls(file)? {
        return Ok(FileAccess::NO_ACLS);
    }
    let (user, default_owner) = own_sids()?;
    let descriptor = descriptor(file, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)?;
    access(&descriptor, &[&user, &default_owner]).ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// DE: Gehört das offene Objekt dem eigenen Konto (Token-Benutzer oder Standard-Eigentümer)? SYSTEM und
/// Administratoren zählen nur als Standard-Eigentümer eines erhöhten Prozesses – wie unter Linux euid,
/// nicht root (#465). Datenträger ohne ACLs (FAT) haben keinen nachweisbaren Eigentümer: `false`.
/// EN: Does the open object belong to the own account (token user or default owner)? SYSTEM and
/// Administrators count only as the default owner of an elevated process – like euid, not root, on
/// Linux (#465). Volumes without ACLs (FAT) have no provable owner: `false`.
/// # Errors
/// DE/EN: Win32-Fehler oder beschädigter Deskriptor / Win32 error or corrupt descriptor.
pub fn owned_by_me(file: &File) -> io::Result<bool> {
    if !persistent_acls(file)? {
        return Ok(false);
    }
    let (user, default_owner) = own_sids()?;
    let descriptor = descriptor(file, OWNER_SECURITY_INFORMATION)?;
    let found = owner(&descriptor).ok_or(io::ErrorKind::InvalidData)?;
    Ok(found == user.as_slice() || found == default_owner.as_slice())
}

/// DE: Selbstrelativer Deskriptor (Eigentümer + DACL) der Datei. EN: Self-relative descriptor of the file.
fn descriptor(file: &File, info: u32) -> io::Result<Vec<u8>> {
    descriptor_of(file.as_raw_handle(), info)
}

/// DE: Selbstrelativer Deskriptor eines beliebigen Kernel-Objekts (Datei, Prozess, Thread); das Handle
/// braucht `READ_CONTROL`. EN: Self-relative descriptor of any kernel object; the handle needs
/// `READ_CONTROL`.
pub(crate) fn descriptor_of(handle: HANDLE, info: u32) -> io::Result<Vec<u8>> {
    let mut needed = 0u32;
    // SAFETY: Size query with a NULL buffer of length 0; only `needed` is written.
    unsafe { GetKernelObjectSecurity(handle, info, std::ptr::null_mut(), 0, &raw mut needed) };
    let mut buffer = vec![0u8; usize::try_from(needed).unwrap_or(0).max(1)];
    let capacity = size_u32(buffer.len())?;
    // SAFETY: Valid handle supplied by the caller; `buffer` has `capacity` writable bytes.
    check(unsafe {
        GetKernelObjectSecurity(
            handle,
            info,
            buffer.as_mut_ptr().cast(),
            capacity,
            &raw mut needed,
        )
    })?;
    buffer.truncate(
        usize::try_from(needed)
            .unwrap_or(buffer.len())
            .min(buffer.len()),
    );
    Ok(buffer)
}

/// DE: SIDs von Token-Benutzer und Standard-Eigentümer als Bytes. EN: Token user and default owner SIDs as bytes.
pub(crate) fn own_sids() -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: Pseudo-handle of the current process; `token` receives a handle closed below.
    check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) })?;
    let user = token_sid(token, TokenUser, |buffer| {
        // SAFETY: On success the 8-byte aligned buffer starts with an initialized TOKEN_USER.
        unsafe { buffer.as_ptr().cast::<TOKEN_USER>().read() }
            .User
            .Sid
            .addr()
    });
    let owner = token_sid(token, TokenOwner, |buffer| {
        // SAFETY: On success the 8-byte aligned buffer starts with an initialized TOKEN_OWNER.
        unsafe { buffer.as_ptr().cast::<TOKEN_OWNER>().read() }
            .Owner
            .addr()
    });
    // SAFETY: `token` was opened above and is closed exactly once.
    unsafe { CloseHandle(token) };
    Ok((user?, owner?))
}

/// DE: Liest eine Token-Angabe und kopiert die darin verwiesene SID (muss im Puffer liegen) als Bytes.
/// EN: Reads a token class and copies the SID it points to (must lie inside the buffer) as bytes.
fn token_sid(
    token: HANDLE,
    class: TOKEN_INFORMATION_CLASS,
    sid_address: impl FnOnce(&[u64]) -> usize,
) -> io::Result<Vec<u8>> {
    let mut len = 0u32;
    // SAFETY: Size query with a NULL buffer of length 0; only `len` is written.
    unsafe { GetTokenInformation(token, class, std::ptr::null_mut(), 0, &raw mut len) };
    let mut buffer = vec![0u64; usize::try_from(len).unwrap_or(0).div_ceil(8).max(1)];
    let capacity = size_u32(buffer.len() * 8)?;
    // SAFETY: `buffer` is 8-byte aligned with `capacity` bytes; Win32 writes at most that many.
    check(unsafe {
        GetTokenInformation(
            token,
            class,
            buffer.as_mut_ptr().cast(),
            capacity,
            &raw mut len,
        )
    })?;
    let offset = sid_address(&buffer)
        .checked_sub(buffer.as_ptr().addr())
        .ok_or(io::ErrorKind::InvalidData)?;
    let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_ne_bytes()).collect();
    sid_at(&bytes, offset)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

#[cfg(test)]
#[path = "windows_acl_read_tests.rs"]
mod tests;
