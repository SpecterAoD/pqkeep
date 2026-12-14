//! DE: Geheime Windows-Ausgaben entstehen mit eigener geschützter ACL (#412).
//! EN: Windows secret outputs are created with their own protected ACL (#412).

use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;

use windows_sys::Win32::Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, DELETE, FILE_ATTRIBUTE_NORMAL, FILE_READ_ATTRIBUTES, READ_CONTROL,
};

use crate::windows_fs::{check, delete_on_close, is_private_own, persistent_acls, size_u32, wide};
use crate::windows_path::verbatim_path;

// DE: OW gilt nur für den tatsächlichen Eigentümer; Vererbung aus dem Elternordner ist gesperrt.
// EN: OW applies only to the actual owner; inheritance from the parent is disabled.
const PRIVATE_FILE_SDDL: &str = "D:P(A;;FA;;;OW)(A;;FA;;;SY)";

/// DE: Die Datei kann keine wirksame private ACL garantieren.
/// EN: The file cannot guarantee an effective private ACL.
#[derive(Debug)]
pub struct UnprotectedTarget;

impl fmt::Display for UnprotectedTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("target does not enforce private file permissions")
    }
}

impl std::error::Error for UnprotectedTarget {}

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
/// DE: Win32-Fehler, vorhandenes Ziel, fehlende dauerhafte ACL-Unterstützung ohne `allow_unprotected`
/// ([`UnprotectedTarget`]) oder eine nicht prüfbare private ACL (unabhängig von `allow_unprotected`).
/// EN: Win32 error, existing target, missing persistent ACL support without `allow_unprotected`
/// ([`UnprotectedTarget`]) or an unverifiable private ACL (regardless of `allow_unprotected`).
pub fn create_private_file(path: &Path, allow_unprotected: bool) -> io::Result<File> {
    let file = create_unchecked(path)?;
    match protection(&file).and_then(|found| decide(&found, allow_unprotected)) {
        Ok(()) => Ok(file),
        Err(error) => {
            // DE: Vor dem ersten Byte nur unser gerade angelegtes Objekt über sein Handle entfernen.
            // EN: Before the first byte, remove only our just-created object through its handle.
            delete_on_close(&file)?;
            Err(error)
        }
    }
}

/// DE: Ergebnis der ACL-Prüfung einer neu angelegten Datei. EN: ACL check result of a newly created file.
#[derive(Debug)]
enum Protection {
    /// DE: Eigene, exakt private ACL. EN: Own, exactly private ACL.
    Private,
    /// DE: Dateisystem speichert keine ACLs (z. B. FAT). EN: File system stores no ACLs (e.g. FAT).
    NoAcls,
    /// DE: ACLs vorhanden, aber Eigentümer oder DACL weichen ab. EN: ACLs present, but owner or DACL differ.
    Mismatch,
}

fn protection(file: &File) -> io::Result<Protection> {
    if !persistent_acls(file)? {
        return Ok(Protection::NoAcls);
    }
    if is_private_own(file)? && exact_private_acl(file)? {
        Ok(Protection::Private)
    } else {
        Ok(Protection::Mismatch)
    }
}

/// DE: Behalten (`Ok`) oder ablehnen (`Err` mit Grund). EN: Keep (`Ok`) or refuse (`Err` with reason).
fn decide(found: &Protection, allow_unprotected: bool) -> io::Result<()> {
    match found {
        Protection::Private => Ok(()),
        Protection::NoAcls if allow_unprotected => Ok(()),
        Protection::NoAcls => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            UnprotectedTarget,
        )),
        // DE: Auf einem Dateisystem mit ACLs deutet eine Abweichung auf ein Problem hin; die Freigabe für FAT
        // hilft dort nicht und gilt deshalb nicht. EN: On a file system with ACLs a mismatch indicates a problem;
        // the FAT opt-in does not help there and therefore does not apply.
        Protection::Mismatch => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "private file ACL could not be verified",
        )),
    }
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
    let path = verbatim_path(path)?;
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

/// DE: Vergleicht die tatsächliche DACL mit der von Windows normalisierten Soll-DACL.
/// EN: Compares the actual DACL with the Windows-normalized expected DACL.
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
    let expected_sddl = wide(OsStr::new(PRIVATE_FILE_SDDL));
    let mut expected_raw: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: The fixed SDDL is NUL terminated; the returned descriptor is owned below.
    check(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            expected_sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut expected_raw,
            std::ptr::null_mut(),
        )
    })?;
    let expected = Descriptor(expected_raw);
    let actual_text = normalized_dacl(raw_descriptor)?;
    let expected_text = normalized_dacl(expected.0)?;
    // SAFETY: Both NUL-terminated strings stay allocated until CompareStringOrdinal returns.
    let comparison =
        unsafe { CompareStringOrdinal(actual_text.0.cast(), -1, expected_text.0.cast(), -1, 0) };
    if comparison == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(comparison == CSTR_EQUAL)
}

fn normalized_dacl(descriptor: PSECURITY_DESCRIPTOR) -> io::Result<Descriptor> {
    let mut text = std::ptr::null_mut();
    // SAFETY: The live descriptor is valid; Win32 allocates the returned string with LocalAlloc.
    check(unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &raw mut text,
            std::ptr::null_mut(),
        )
    })?;
    if text.is_null() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Descriptor(text.cast()))
}

#[cfg(test)]
#[path = "windows_private_file_tests.rs"]
mod tests;
