//! DE: Linux-Verzeichnisdaten direkt in vorab gesperrten Caller-Puffer lesen.
//! EN: Read Linux directory data directly into prelocked caller-owned storage.
#[cfg(test)]
use super::native_path::NativePath;
use crate::{
    Error, Result,
    crypto::{secret_state::SecretState, secret_workspace::SecretWorkspace},
};
#[cfg(test)]
use rustix::fs::{CWD, Mode, OFlags, openat};
use rustix::{
    fd::OwnedFd,
    fs::{RawDir, RawDirEntry},
};
use std::{ffi::CStr, mem::MaybeUninit};
use zeroize::ZeroizeOnDrop;

// DE: Höchstens u16-Recordlänge plus Rustix-Ausrichtung; nur öffentliche Initialisierung.
// EN: At most a u16 record length plus Rustix alignment; public initialization only.
const STORAGE: usize = 65_536 + align_of::<u64>() - 1;
impl ZeroizeOnDrop for crate::crypto::secret_buffer::SecretBuffer<MaybeUninit<u8>> {}

struct Reader<'a>(Option<RawDir<'a, OwnedFd>>);
impl Drop for Reader<'_> {
    fn drop(&mut self) {
        self.0 = None;
    }
}
impl ZeroizeOnDrop for Reader<'_> {}

struct Entry<'a>(Option<RawDirEntry<'a>>);
impl Drop for Entry<'_> {
    fn drop(&mut self) {
        self.0 = None;
    }
}
impl ZeroizeOnDrop for Entry<'_> {}

#[cfg(test)]
pub(super) fn visit(path: &NativePath, mut consume: impl FnMut(&CStr) -> Result<()>) -> Result<()> {
    let fd = openat(
        CWD,
        path.c_str()?,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    visit_fd(fd, &mut consume)
}

pub(super) fn visit_file(
    file: &std::fs::File,
    consume: impl FnMut(&CStr) -> Result<()>,
) -> Result<()> {
    visit_fd(file.try_clone()?.into(), consume)
}

fn visit_fd(fd: OwnedFd, mut consume: impl FnMut(&CStr) -> Result<()>) -> Result<()> {
    let mut storage = SecretWorkspace::with_capacity(STORAGE)?;
    for _ in 0..STORAGE {
        storage.push_preallocated(MaybeUninit::new(0))?;
    }
    #[cfg(test)]
    tests::storage(&storage);
    let mut reader = SecretState::new(Reader(None))?;
    // DE: Konkreter Iterator samt FD/Puffergeometrie vor erster Ausgabe gesperrt.
    // EN: Concrete iterator, including FD/buffer geometry, locked before first output.
    reader.get_mut().0 = Some(RawDir::new(fd, storage.expose_mut()));
    loop {
        // DE: Auch den konkreten RawDirEntry vor privater Befüllung sperren.
        // EN: Prelock the actual RawDirEntry before its private population too.
        #[cfg(test)]
        tests::reader(&reader);
        let mut entry = SecretState::new(Entry(None))?;
        entry.get_mut().0 = reader
            .get_mut()
            .0
            .as_mut()
            .ok_or(Error::Crypto)?
            .next()
            .transpose()
            .map_err(std::io::Error::from)?;
        #[cfg(test)]
        tests::entry(&entry);
        let Some(entry) = &entry.get().0 else {
            return Ok(());
        };
        let name = entry.file_name();
        if name != c"." && name != c".." {
            consume(name)?;
        }
    }
}

#[cfg(test)]
#[path = "native_directory_tests.rs"]
mod tests;
