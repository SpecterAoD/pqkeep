//! DE: Schmale Datei-FFI für sichere Ausgaben (#338, GHSA-9vh5-2vch-2r68): Identität eines offenen
//! Objekts, Umbenennen und Löschen über das Handle (nicht über einen austauschbaren Namen) und ein
//! Ordner mit geschützter, nicht geerbter Zugriffsliste (nur Eigentümer und SYSTEM).
//! EN: Narrow file FFI for safe outputs (#338, GHSA-9vh5-2vch-2r68): identity of an open object,
//! rename and delete via the handle (not via a swappable name) and a directory with a protected,
//! non-inherited access list (owner and SYSTEM only).

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, EqualSid, GetSecurityDescriptorControl, GetTokenInformation,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES,
    TOKEN_OWNER, TOKEN_QUERY, TokenOwner,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, FILE_DISPOSITION_INFO, FILE_RENAME_INFO,
    FileDispositionInfo, FileRenameInfo, GetFileInformationByHandle, GetVolumeInformationByHandleW,
    SetFileInformationByHandle,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// DE: Geschützte Zugriffsliste: nur Eigentümer (OW) und SYSTEM, nicht vom Elternordner geerbt.
/// EN: Protected access list: owner (OW) and SYSTEM only, not inherited from the parent.
const PRIVATE_DIR_SDDL: &str = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)";

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain(Some(0)).collect()
}

fn check(result: windows_sys::core::BOOL) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn size_u32(len: usize) -> io::Result<u32> {
    u32::try_from(len).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

/// DE: Datenträger-Seriennummer und Datei-Index des offenen Objekts.
/// EN: Volume serial number and file index of the open object.
/// # Errors
/// DE/EN: Win32-Fehler der Abfrage / Win32 query error.
pub fn file_id(file: &File) -> io::Result<(u32, u64)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: The handle is owned by `file` and valid for this call; `info` is an exclusive,
    // initialized output buffer of the expected type that Win32 does not retain.
    check(unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) })?;
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok((info.dwVolumeSerialNumber, index))
}

/// DE: Benennt genau das offene Objekt in `target` um, ohne ein vorhandenes Ziel zu ersetzen
/// (atomar; Handle braucht DELETE-Zugriff). EN: Renames exactly the open object to `target`
/// without replacing an existing target (atomic; the handle needs DELETE access).
/// # Errors
/// DE/EN: `AlreadyExists`, wenn das Ziel existiert, sonst Win32-Fehler / if the target exists.
pub fn rename_no_replace(file: &File, target: &Path) -> io::Result<()> {
    rename_by_handle(file, target, false, false)
}

/// DE: Wie [`rename_no_replace`], ersetzt aber ein vorhandenes Ziel (Überschreiben auf Wunsch).
/// EN: Like [`rename_no_replace`] but replaces an existing target (overwrite on request).
/// # Errors
/// DE/EN: Win32-Fehler / Win32 error.
pub fn rename_replace(file: &File, target: &Path) -> io::Result<()> {
    rename_by_handle(file, target, true, false)
}

/// DE: Eine vorher zur Löschung markierte Datei veröffentlichen. Bei Fehlschlag erneut markieren.
/// EN: Publish a file previously marked for deletion. Restore its disposition on rename failure.
/// Bei Abbruch zwischen Freigabe und Umbenennen kann ein Name verbleiben.
/// Termination between clearing disposition and renaming can leave a name.
///
/// # Errors
/// DE/EN: Win32-Fehler, auch bei bestehendem Ziel ohne Ersetzen / Win32 error, including collision.
pub fn publish_pending(file: &File, target: &Path, replace: bool) -> io::Result<()> {
    rename_by_handle(file, target, replace, true)
}

fn rename_by_handle(file: &File, target: &Path, replace: bool, pending: bool) -> io::Result<()> {
    let target = std::path::absolute(target)?;
    let _parents = crate::hold_ancestors(&target)?;
    let name: Vec<u16> = target.as_os_str().encode_wide().collect();
    let name_bytes = name.len() * 2;
    let offset = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let size = offset + name_bytes + 2;
    // DE: Nullinitialisiert → RootDirectory = NULL; ReplaceIfExists folgt `replace`.
    // EN: Zero-initialized → RootDirectory = NULL; ReplaceIfExists follows `replace`.
    let mut buffer = vec![0u64; size.div_ceil(8)];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: `buffer` is 8-byte aligned, zeroed and at least `size` bytes long, so the header and
    // `name.len()` UTF-16 units after `FileName` stay inside it; the pointers derive from `buffer`.
    unsafe {
        (*info).Anonymous.ReplaceIfExists = replace;
        (*info).FileNameLength = size_u32(name_bytes)?;
        let dest = (&raw mut (*info).FileName).cast::<u16>();
        std::ptr::copy_nonoverlapping(name.as_ptr(), dest, name.len());
    }
    let size = size_u32(size)?;
    if pending {
        disposition(file, false)?;
    }
    // SAFETY: Valid handle owned by `file`; `info` points to `size` initialized bytes that Win32
    // only reads during the call.
    let ok = unsafe {
        SetFileInformationByHandle(file.as_raw_handle(), FileRenameInfo, info.cast(), size)
    };
    let result = check(ok);
    if pending && result.is_err() {
        disposition(file, true)?;
    }
    result
}

/// DE: Markiert das offene Objekt zum Löschen beim Schließen (über das Handle, nicht den Namen).
/// EN: Marks the open object for deletion on close (via the handle, not the name).
/// # Errors
/// DE/EN: Win32-Fehler / Win32 error.
pub fn delete_on_close(file: &File) -> io::Result<()> {
    disposition(file, true)
}

fn disposition(file: &File, delete: bool) -> io::Result<()> {
    let info = FILE_DISPOSITION_INFO { DeleteFile: delete };
    let size = size_u32(std::mem::size_of::<FILE_DISPOSITION_INFO>())?;
    // SAFETY: Valid handle owned by `file`; `info` is an initialized value read during the call.
    check(unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const info).cast(),
            size,
        )
    })
}

/// DE: Legt einen neuen Ordner mit geschützter Zugriffsliste an (nur Eigentümer und SYSTEM).
/// EN: Creates a new directory with a protected access list (owner and SYSTEM only).
/// # Errors
/// DE/EN: `AlreadyExists` oder Win32-Fehler / or Win32 error.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    let sddl = wide(OsStr::new(PRIVATE_DIR_SDDL));
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `sddl` is a NUL-terminated UTF-16 string; `descriptor` receives a LocalAlloc'd
    // descriptor that is freed below; the size output is optional (NULL).
    check(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            std::ptr::null_mut(),
        )
    })?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_u32(std::mem::size_of::<SECURITY_ATTRIBUTES>())?,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let name = wide(path.as_os_str());
    // SAFETY: `name` is NUL-terminated; `attributes` and its descriptor are valid for the call.
    let result = check(unsafe { CreateDirectoryW(name.as_ptr(), &raw const attributes) });
    // SAFETY: `descriptor` was allocated by ConvertStringSecurityDescriptor… and is freed once.
    unsafe { LocalFree(descriptor) };
    result
}

/// DE/EN: `FILE_PERSISTENT_ACLS` (Win32 `SystemServices`).
const FILE_PERSISTENT_ACLS: u32 = 0x8;

/// DE: Speichert der Datenträger des offenen Objekts Zugriffslisten dauerhaft (NTFS ja, FAT nein)?
/// EN: Does the volume of the open object store access lists persistently (NTFS yes, FAT no)?
/// # Errors
/// DE/EN: Win32-Fehler / Win32 error.
pub fn persistent_acls(file: &File) -> io::Result<bool> {
    let mut flags = 0u32;
    // SAFETY: Valid handle owned by `file`; all string buffers are NULL with size 0 and only the
    // flags output is requested.
    check(unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut flags,
            std::ptr::null_mut(),
            0,
        )
    })?;
    Ok(flags & FILE_PERSISTENT_ACLS != 0)
}

/// DE: Gehört das offene Objekt dem Standard-Eigentümer dieses Prozesses, und ist seine
/// Zugriffsliste geschützt (nicht geerbt)? So erkennt PQKeep, dass ein frisch geöffneter
/// Temporärordner wirklich der eigene, mit [`create_private_dir`] angelegte ist.
/// EN: Is the open object owned by this process's default owner and is its access list protected
/// (not inherited)? This way PQKeep recognises that a freshly opened temporary directory really is
/// its own one created with [`create_private_dir`].
/// # Errors
/// DE/EN: Win32-Fehler / Win32 error.
pub fn is_private_own(file: &File) -> io::Result<bool> {
    let mut owner: PSID = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: Valid handle owned by `file`; the owner pointer points into `descriptor`, which
    // Win32 allocates with LocalAlloc and which is freed below after the last use of `owner`.
    let error = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &raw mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(
            i32::try_from(error).unwrap_or(i32::MAX),
        ));
    }
    let result = protected_and_owned(descriptor, owner);
    // SAFETY: `descriptor` was allocated by GetSecurityInfo and is freed exactly once.
    unsafe { LocalFree(descriptor) };
    result
}

fn protected_and_owned(descriptor: PSECURITY_DESCRIPTOR, owner: PSID) -> io::Result<bool> {
    let (mut control, mut revision) = (0u16, 0u32);
    // SAFETY: `descriptor` is a valid descriptor from GetSecurityInfo; outputs are exclusive.
    check(unsafe {
        GetSecurityDescriptorControl(descriptor, &raw mut control, &raw mut revision)
    })?;
    if control & SE_DACL_PROTECTED == 0 {
        return Ok(false);
    }
    // SAFETY: Both SIDs are valid for the duration of the call (see `with_process_owner`).
    with_process_owner(|own| unsafe { EqualSid(owner, own) } != 0)
}

/// DE: Ruft `f` mit dem Standard-Eigentümer (`TokenOwner`) des eigenen Prozesses auf.
/// EN: Calls `f` with this process's default owner (`TokenOwner`).
fn with_process_owner<T>(f: impl FnOnce(PSID) -> T) -> io::Result<T> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: Pseudo-handle of the current process; `token` receives a handle closed below.
    check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) })?;
    let mut len = 0u32;
    // SAFETY: Size query with a NULL buffer of length 0; only `len` is written.
    unsafe { GetTokenInformation(token, TokenOwner, std::ptr::null_mut(), 0, &raw mut len) };
    let mut buffer = vec![0u64; usize::try_from(len).unwrap_or(0).div_ceil(8).max(1)];
    let capacity = size_u32(buffer.len() * 8)?;
    // SAFETY: `buffer` is 8-byte aligned with `capacity` bytes; Win32 writes at most that many.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenOwner,
            buffer.as_mut_ptr().cast(),
            capacity,
            &raw mut len,
        )
    };
    // SAFETY: `token` was opened above and is closed exactly once.
    unsafe { CloseHandle(token) };
    check(ok)?;
    // SAFETY: On success `buffer` starts with an initialized TOKEN_OWNER whose SID lies in `buffer`,
    // which stays alive while `f` runs.
    let owner = unsafe { (*buffer.as_ptr().cast::<TOKEN_OWNER>()).Owner };
    Ok(f(owner))
}

#[cfg(test)]
#[path = "windows_fs_tests.rs"]
mod tests;
