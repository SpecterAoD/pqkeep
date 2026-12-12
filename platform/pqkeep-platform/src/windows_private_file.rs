//! DE: Geheime Windows-Ausgaben entstehen mit eigener geschützter ACL (#412).
//! EN: Windows secret outputs are created with their own protected ACL (#412).

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;

use windows_sys::Win32::Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid,
    GetAce, GetLengthSid, IsValidAcl, IsValidSid, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    WELL_KNOWN_SID_TYPE, WinCreatorOwnerRightsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, DELETE, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, FILE_READ_ATTRIBUTES,
    READ_CONTROL,
};

use crate::windows_fs::{check, delete_on_close, is_private_own, persistent_acls, size_u32, wide};

// DE: OW gilt nur für den tatsächlichen Eigentümer; Vererbung aus dem Elternordner ist gesperrt.
// EN: OW applies only to the actual owner; inheritance from the parent is disabled.
const PRIVATE_FILE_SDDL: &str = "D:P(A;;FA;;;OW)(A;;FA;;;SY)";

struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: ConvertStringSecurityDescriptor… allocates this pointer with LocalAlloc.
        unsafe { LocalFree(self.0) };
    }
}

/// DE: Erstellt eine neue Datei mit geschützter ACL (Eigentümer und SYSTEM), ohne Datenfreigabe.
/// EN: Creates a new file with a protected owner-and-SYSTEM ACL and no data sharing.
/// # Errors
/// DE/EN: Win32-Fehler, vorhandenes Ziel oder fehlende dauerhafte ACL-Unterstützung.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    let file = create_unchecked(path)?;
    let protected = persistent_acls(&file).and_then(|yes| {
        if yes {
            is_private_own(&file).and_then(|own| {
                if own {
                    exact_private_acl(&file)
                } else {
                    Ok(false)
                }
            })
        } else {
            Ok(false)
        }
    });
    if matches!(protected.as_ref(), Ok(true)) {
        return Ok(file);
    }
    let error = protected
        .err()
        .unwrap_or_else(|| io::ErrorKind::PermissionDenied.into());
    // DE: Vor dem ersten Byte nur unser gerade angelegtes Objekt über sein Handle entfernen.
    // EN: Before the first byte, remove only our just-created object through its handle.
    delete_on_close(&file)?;
    Err(error)
}

fn create_unchecked(path: &Path) -> io::Result<File> {
    let sddl = wide(OsStr::new(PRIVATE_FILE_SDDL));
    let mut raw_descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: NUL-terminated SDDL; output pointer is owned and freed by Descriptor below.
    check(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut raw_descriptor,
            std::ptr::null_mut(),
        )
    })?;
    let descriptor = Descriptor(raw_descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_u32(std::mem::size_of::<SECURITY_ATTRIBUTES>())?,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let name = wide(path.as_os_str());
    // SAFETY: NUL-terminated path and valid attributes are retained until CreateFileW returns.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL,
            0,
            &raw const attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned a new, valid owned handle, transferred exactly once to File.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn known_sid(kind: WELL_KNOWN_SID_TYPE) -> io::Result<[u32; 17]> {
    let mut buffer = [0u32; 17];
    let mut size = size_u32(std::mem::size_of_val(&buffer))?;
    // SAFETY: The aligned buffer has `size` bytes, and Win32 writes no more than this length.
    check(unsafe {
        CreateWellKnownSid(
            kind,
            std::ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &raw mut size,
        )
    })?;
    Ok(buffer)
}

/// DE: Prüft die zwei expliziten ACEs; eine geschützte, aber zu breite ACL reicht nicht.
/// EN: Checks the two explicit ACEs; a protected but overbroad ACL is insufficient.
fn exact_private_acl(file: &File) -> io::Result<bool> {
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut raw_descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: The file handle is valid, output pointers are exclusive and the allocated descriptor
    // stays alive while the returned ACL is inspected.
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut dacl,
            std::ptr::null_mut(),
            &raw mut raw_descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(status).unwrap_or(i32::MAX),
        ));
    }
    let _descriptor = Descriptor(raw_descriptor);
    if raw_descriptor.is_null() || dacl.is_null() {
        return Ok(false);
    }
    let owner_rights = known_sid(WinCreatorOwnerRightsSid)?;
    let system = known_sid(WinLocalSystemSid)?;
    check_aces(
        dacl,
        owner_rights.as_ptr().cast_mut().cast(),
        system.as_ptr().cast_mut().cast(),
    )
}

fn check_aces(
    dacl: *mut ACL,
    owner_rights: *mut core::ffi::c_void,
    system: *mut core::ffi::c_void,
) -> io::Result<bool> {
    // SAFETY: The non-null ACL belongs to the live descriptor from GetSecurityInfo.
    if dacl.is_null() || unsafe { IsValidAcl(dacl) } == 0 {
        return Ok(false);
    }
    // SAFETY: IsValidAcl accepted the ACL header and its bounds.
    if unsafe { (*dacl).AceCount } != 2 {
        return Ok(false);
    }
    let (mut owner_seen, mut system_seen) = (false, false);
    for index in 0..2 {
        let mut raw = std::ptr::null_mut();
        // SAFETY: The ACL and output pointer are valid; indexes are below AceCount.
        check(unsafe { GetAce(dacl, index, &raw mut raw) })?;
        if raw.is_null() {
            return Ok(false);
        }
        // SAFETY: GetAce returned a valid ACE; inspect its header before the larger cast.
        let header = unsafe { &*raw.cast::<ACE_HEADER>() };
        if header.AceType != 0
            || usize::from(header.AceSize) < std::mem::size_of::<ACCESS_ALLOWED_ACE>()
        {
            return Ok(false);
        }
        // SAFETY: The checked ACE size covers ACCESS_ALLOWED_ACE and its SID start.
        let ace = unsafe { &*raw.cast::<ACCESS_ALLOWED_ACE>() };
        if ace.Header.AceFlags != 0 || ace.Mask != FILE_ALL_ACCESS {
            return Ok(false);
        }
        let sid = (&raw const ace.SidStart).cast_mut().cast();
        // SAFETY: The validated ACL and ACE contain a SID start.
        if unsafe { IsValidSid(sid) } == 0 {
            return Ok(false);
        }
        // SAFETY: IsValidSid accepted the SID header; its length is checked against this ACE.
        let sid_len = unsafe { GetLengthSid(sid) } as usize;
        if sid_len
            > usize::from(header.AceSize) - std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart)
        {
            return Ok(false);
        }
        // SAFETY: The ACE SID and both well-known SID buffers stay valid for this call.
        let owner = unsafe { EqualSid(sid, owner_rights) } != 0;
        // SAFETY: As above.
        let sys = unsafe { EqualSid(sid, system) } != 0;
        if !(owner || sys) || (owner && owner_seen) || (sys && system_seen) {
            return Ok(false);
        }
        owner_seen |= owner;
        system_seen |= sys;
    }
    Ok(owner_seen && system_seen)
}

#[cfg(test)]
#[path = "windows_private_file_tests.rs"]
mod tests;
