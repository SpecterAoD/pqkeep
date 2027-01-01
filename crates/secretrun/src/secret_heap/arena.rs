//! Region of one call, in secret memory of the platform (`mem`).

use crate::{Error, mem};

/// The secret region; unmapped on drop.
pub(super) struct Arena {
    pub(super) base: *mut u8,
    pub(super) len: usize,
}

impl Arena {
    /// `len` is a multiple of the page size.
    pub(super) fn new(len: usize, mlock: bool) -> Result<Self, Error> {
        let (base, _) = mem::map(len, None, mlock).map_err(Error::mapping)?;
        Ok(Self { base, len })
    }

    pub(super) fn base(&self) -> *mut u8 {
        self.base
    }

    /// Are the first `used` bytes all zero?
    #[cfg(test)]
    pub(super) fn is_zero(&self, used: usize) -> bool {
        (0..used.min(self.len)).all(|at| {
            // SAFETY: Our own, fully zeroed region; no other thread writes to it.
            unsafe { core::ptr::read_volatile(self.base.add(at)) == 0 }
        })
    }
}

impl Drop for Arena {
    fn drop(&mut self) {
        mem::unmap(self.base, self.len);
    }
}
