//! DE: Liest Eigentümer und DACL einer offenen Datei und bewertet sie mit [`crate::acl_policy`] (#129).
//! Jeder Win32-Fehler ist ein Fehler, nie „privat“ (fail-closed).
//! EN: Reads owner and DACL of an open file and evaluates them with [`crate::acl_policy`] (#129).
//! Every Win32 error is an error, never "private" (fail closed).

use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
    DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetLengthSid,
    GetTokenInformation, IsValidSid, IsWellKnownSid, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, TOKEN_INFORMATION_CLASS, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER,
    TokenOwner, TokenUser, WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid,
    WinLocalSystemSid,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::acl_policy::{Ace, AceKind, FileAccess, Trustee, evaluate, sid_fits};
use crate::windows_fs::{check, persistent_acls, size_u32};

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const ACCESS_DENIED_OBJECT_ACE_TYPE: u8 = 6;
const ACCESS_DENIED_CALLBACK_ACE_TYPE: u8 = 10;
const ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE: u8 = 12;
const INHERIT_ONLY_ACE: u8 = 0x08;

/// DE: Was andere Konten mit der offenen Datei tun können. Datenträger ohne dauerhafte ACLs (FAT)
/// liefern [`FileAccess::NO_ACLS`].
/// EN: What other accounts can do with the open file. Volumes without persistent ACLs (FAT) yield
/// [`FileAccess::NO_ACLS`].
/// # Errors
/// DE/EN: Win32-Fehler / Win32 error.
pub fn file_access(file: &File) -> io::Result<FileAccess> {
    if !persistent_acls(file)? {
        return Ok(FileAccess::NO_ACLS);
    }
    let me = Me::current()?;
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut raw: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: Valid handle owned by `file`; `owner` and `dacl` point into `raw`, which Win32
    // allocates with LocalAlloc and which `_descriptor` frees after their last use.
    let error = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            std::ptr::null_mut(),
            &raw mut dacl,
            std::ptr::null_mut(),
            &raw mut raw,
        )
    };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(error).unwrap_or(i32::MAX),
        ));
    }
    let _descriptor = Local(raw);
    if raw.is_null() || owner.is_null() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let owner = me.classify(owner)?;
    if dacl.is_null() {
        return Ok(evaluate(owner, None));
    }
    Ok(evaluate(owner, Some(&entries(dacl, &me)?)))
}

/// DE: Liest alle ACEs der DACL. EN: Reads all ACEs of the DACL.
fn entries(dacl: *mut ACL, me: &Me) -> io::Result<Vec<Ace>> {
    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    // SAFETY: `dacl` is a valid ACL inside the live descriptor; `info` is exclusive and sized.
    check(unsafe {
        GetAclInformation(
            dacl,
            (&raw mut info).cast(),
            size_u32(size_of::<ACL_SIZE_INFORMATION>())?,
            AclSizeInformation,
        )
    })?;
    (0..info.AceCount)
        .map(|index| entry(dacl, index, me))
        .collect()
}

fn entry(dacl: *mut ACL, index: u32, me: &Me) -> io::Result<Ace> {
    let mut raw: *mut core::ffi::c_void = std::ptr::null_mut();
    // SAFETY: `index` < AceCount of the valid ACL; `raw` receives a pointer into the ACL.
    check(unsafe { GetAce(dacl, index, &raw mut raw) })?;
    if raw.is_null() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: Non-null pointer from GetAce into the live ACL; every ACE starts with an ACE_HEADER
    // (unaligned read: ACEs are only 4-byte aligned).
    let header = unsafe { raw.cast::<ACE_HEADER>().read_unaligned() };
    let inherit_only = header.AceFlags & INHERIT_ONLY_ACE != 0;
    let kind = match header.AceType {
        ACCESS_ALLOWED_ACE_TYPE => AceKind::Allow,
        ACCESS_DENIED_ACE_TYPE
        | ACCESS_DENIED_OBJECT_ACE_TYPE
        | ACCESS_DENIED_CALLBACK_ACE_TYPE
        | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE => AceKind::Deny,
        _ => AceKind::Unknown,
    };
    if kind != AceKind::Allow {
        let (mask, trustee) = (0, Trustee::Other);
        return Ok(Ace {
            kind,
            inherit_only,
            mask,
            trustee,
        });
    }
    // DE: Kopf + Maske + kleinste SID müssen im ACE liegen, bevor Maske und SID gelesen werden.
    // EN: Header + mask + smallest SID must lie inside the ACE before mask and SID are read.
    if !sid_fits(header.AceSize, 8) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let ace = raw.cast::<ACCESS_ALLOWED_ACE>();
    // SAFETY: Type 0 has the ACCESS_ALLOWED_ACE layout and AceSize covers header, mask and at least
    // the fixed SID part; `SidStart` lies inside the ACE.
    let (mask, sid): (u32, PSID) = unsafe {
        (
            (&raw const (*ace).Mask).read_unaligned(),
            (&raw const (*ace).SidStart).cast_mut().cast(),
        )
    };
    let trustee = me.classify_within(sid, header.AceSize)?;
    Ok(Ace {
        kind,
        inherit_only,
        mask,
        trustee,
    })
}

/// DE: Token-Benutzer und Standard-Eigentümer des eigenen Prozesses (Puffer bleiben gültig).
/// EN: Token user and default owner of this process (buffers stay valid).
struct Me {
    user: Vec<u64>,
    owner: Vec<u64>,
}

impl Me {
    fn current() -> io::Result<Self> {
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: Pseudo-handle of the current process; `token` receives a handle closed below.
        check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) })?;
        let result = token_info(token, TokenUser)
            .and_then(|user| Ok((user, token_info(token, TokenOwner)?)));
        // SAFETY: `token` was opened above and is closed exactly once.
        unsafe { CloseHandle(token) };
        let (user, owner) = result?;
        Ok(Self { user, owner })
    }

    /// DE: Wie [`Self::classify`], aber die SID muss vollständig im ACE liegen. EN: SID must lie fully inside the ACE.
    fn classify_within(&self, sid: PSID, ace_size: u16) -> io::Result<Trustee> {
        // SAFETY: `sid` points inside the ACE; IsValidSid reads only the SID's own fields.
        if unsafe { IsValidSid(sid) } == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: `sid` is a valid SID (checked above); GetLengthSid only reads it.
        if !sid_fits(ace_size, unsafe { GetLengthSid(sid) }) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.classify(sid)
    }

    fn classify(&self, sid: PSID) -> io::Result<Trustee> {
        // SAFETY: `sid` points into a live descriptor/ACL; IsValidSid only reads it.
        if unsafe { IsValidSid(sid) } == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // SAFETY: On success both buffers start with an initialized TOKEN_USER / TOKEN_OWNER whose
        // SIDs lie inside the buffers, which live as long as `self`.
        let own = unsafe {
            [
                (*self.user.as_ptr().cast::<TOKEN_USER>()).User.Sid,
                (*self.owner.as_ptr().cast::<TOKEN_OWNER>()).Owner,
            ]
        };
        // SAFETY: All SIDs are valid for the duration of the calls.
        let trusted = own.iter().any(|&mine| unsafe { EqualSid(sid, mine) } != 0)
            || [
                WinLocalSystemSid,
                WinBuiltinAdministratorsSid,
                WinCreatorOwnerRightsSid,
            ]
            .into_iter()
            .any(|known| unsafe { IsWellKnownSid(sid, known) } != 0);
        Ok(if trusted {
            Trustee::Trusted
        } else {
            Trustee::Other
        })
    }
}

fn token_info(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<u64>> {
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
    Ok(buffer)
}

/// DE: Gibt einen mit `LocalAlloc` belegten Deskriptor frei. EN: Frees a `LocalAlloc`-allocated descriptor.
struct Local(PSECURITY_DESCRIPTOR);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: Allocated by GetSecurityInfo (or NULL, which LocalFree accepts) and freed once.
        unsafe { LocalFree(self.0) };
    }
}

#[cfg(test)]
#[path = "windows_acl_read_tests.rs"]
mod tests;
