//! Fixed buffers for secrets, each in its own `memfd_secret` mapping: length first, then the elements. Outside the kernel
//! direct map, never swapped, excluded from dumps and absent in a forked child; overwritten before it is unmapped.
//! Deliberately no `Debug`, `Display`, `Clone` or `Serialize`.

use crate::secret_heap::{abort_with, page_size};
use crate::{secret_stack::wipe, secretmem_linux};
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use core::ptr::NonNull;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Secret memory could not be provided or locked completely; nothing is stored unprotected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockError;

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("secret memory could not be locked")
    }
}

impl std::error::Error for LockError {}

/// Fixed buffer of `T` in secret memory. It never grows or moves, and is overwritten when it is dropped.
///
/// Every buffer takes at least one page of the `RLIMIT_MEMLOCK` quota. A child process created with `fork` does not have
/// the buffer: reading it there ends the child, dropping it does nothing.
pub struct SecretWorkspace<T> {
    map: NonNull<u8>,
    /// Size of the mapping, a multiple of the page size.
    size: usize,
    /// Process that created the mapping; in a forked child something else may lie at the address.
    owner: libc::pid_t,
    elements: PhantomData<T>,
}

/// Secret bytes: keys, seeds, passphrases, plaintext.
pub type SecretBytes = SecretWorkspace<u8>;

// SAFETY: The buffer owns its mapping alone, like a `Vec<T>`; shared access only reads.
unsafe impl<T: Send> Send for SecretWorkspace<T> {}
// SAFETY: As above; `&SecretWorkspace<T>` only gives out `&[T]`.
unsafe impl<T: Sync> Sync for SecretWorkspace<T> {}

fn process() -> libc::pid_t {
    // SAFETY: System call without preconditions.
    unsafe { libc::getpid() }
}

impl<T> SecretWorkspace<T> {
    /// Distance of the elements from the start of the mapping.
    const OFFSET: usize = {
        assert!(align_of::<T>() <= 4096, "alignment above the page size");
        size_of::<usize>().next_multiple_of(align_of::<T>())
    };

    /// The mapping; ends a forked child, where it does not exist.
    fn base(&self) -> *mut u8 {
        if process() != self.owner {
            abort_with(b"secretrun: secret buffer used after fork, aborting\n");
        }
        self.map.as_ptr()
    }

    /// Pointer to the elements and their number.
    // The mapping is page aligned and `OFFSET` a multiple of the alignment of `T`.
    #[allow(clippy::cast_ptr_alignment)]
    fn parts(&self) -> (*mut T, usize) {
        let base = self.base();
        // SAFETY: The mapping starts with the length and has room for `OFFSET` bytes; both were written on creation.
        unsafe { (base.add(Self::OFFSET).cast(), base.cast::<usize>().read()) }
    }

    /// Read access to the elements. Do not log.
    #[must_use]
    pub fn expose(&self) -> &[T] {
        let (elements, len) = self.parts();
        // SAFETY: The first `len` elements are initialized, aligned and owned by `self`.
        unsafe { core::slice::from_raw_parts(elements, len) }
    }

    /// Write access to the elements.
    pub fn expose_mut(&mut self) -> &mut [T] {
        let (elements, len) = self.parts();
        // SAFETY: As in `expose`; `&mut self` makes the access exclusive.
        unsafe { core::slice::from_raw_parts_mut(elements, len) }
    }

    /// Number of elements.
    #[must_use]
    pub fn len(&self) -> usize {
        self.parts().1
    }

    /// `true` without elements.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<T: Copy + Default> SecretWorkspace<T> {
    /// `len` default elements (bytes: zero) in `memfd_secret` memory.
    ///
    /// # Errors
    /// [`LockError`] if the memory is missing or the quota is exhausted.
    pub fn zeroed(len: usize) -> Result<Self, LockError> {
        Self::zeroed_allow_mlock(len, false)
    }

    /// As [`Self::zeroed`]; `allow` permits weaker memory (`mlock`) if `memfd_secret` is missing or its quota is
    /// insufficient, see [`Limits::allow_mlock`](crate::Limits::allow_mlock).
    ///
    /// # Errors
    /// [`LockError`] if no permitted memory is available.
    // The mapping is page aligned and `OFFSET` a multiple of the alignment of `T`.
    #[allow(clippy::cast_ptr_alignment)]
    pub fn zeroed_allow_mlock(len: usize, allow: bool) -> Result<Self, LockError> {
        let page = page_size().map_err(|_| LockError)?;
        let size = len
            .checked_mul(size_of::<T>())
            .and_then(|bytes| bytes.checked_add(Self::OFFSET))
            .and_then(|bytes| bytes.checked_next_multiple_of(page))
            .filter(|size| isize::try_from(*size).is_ok())
            .ok_or(LockError)?;
        let (base, _) = secretmem_linux::map(size, None, allow).map_err(|_| LockError)?;
        let buffer = Self {
            map: NonNull::new(base).ok_or(LockError)?,
            size,
            owner: process(),
            elements: PhantomData,
        };
        // SAFETY: The new mapping has room for the length and `len` aligned elements. `T: Copy` has no destructor.
        unsafe {
            let elements = base.add(Self::OFFSET).cast::<T>();
            (0..len).for_each(|at| elements.add(at).write(T::default()));
            base.cast::<usize>().write(len);
        }
        Ok(buffer)
    }

    /// Copies `source`; the caller remains responsible for the original.
    ///
    /// # Errors
    /// As [`Self::zeroed`].
    pub fn from_slice(source: &[T]) -> Result<Self, LockError> {
        let mut buffer = Self::zeroed(source.len())?;
        buffer.expose_mut().copy_from_slice(source);
        Ok(buffer)
    }

    /// Shortens the buffer and overwrites the removed elements. A larger `len` changes nothing.
    // As in `zeroed_allow_mlock`.
    #[allow(clippy::cast_ptr_alignment)]
    pub fn truncate(&mut self, len: usize) {
        let (elements, old) = self.parts();
        if len >= old {
            return;
        }
        // SAFETY: The elements from `len` on belong to the buffer; as `MaybeUninit` they may be overwritten with zeros, and
        // the shorter length excludes them from any later access.
        unsafe {
            self.map.as_ptr().cast::<usize>().write(len);
            core::slice::from_raw_parts_mut(elements.add(len).cast::<MaybeUninit<T>>(), old - len)
                .zeroize();
        }
    }
}

/// Overwrites the whole mapping; the buffer is empty afterwards.
impl<T> Zeroize for SecretWorkspace<T> {
    fn zeroize(&mut self) {
        // SAFETY: The mapping is ours, page aligned and a multiple of 8 long; no element needs a destructor, because only
        // `T: Copy` can be created.
        unsafe { wipe(self.base(), self.size) };
    }
}

impl<T> ZeroizeOnDrop for SecretWorkspace<T> {}

impl<T> Drop for SecretWorkspace<T> {
    fn drop(&mut self) {
        // A forked child has no mapping to release.
        if process() != self.owner {
            return;
        }
        self.zeroize();
        #[cfg(test)]
        tests::before_unmap(self);
        secretmem_linux::unmap(self.map.as_ptr(), self.size);
    }
}

#[cfg(test)]
#[path = "secret_buffer_tests.rs"]
mod tests;
