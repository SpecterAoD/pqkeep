//! DE: Geprüfte NT-Namensgeometrie; konkreten Cursor vor privaten Headern sperren.
//! EN: Checked NT name geometry; prelock the concrete cursor before private headers.
use crate::{Error, Result};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Default)]
pub(super) struct Records {
    pub(super) used: usize,
    pub(super) position: usize,
    pub(super) next: usize,
    pub(super) name_bytes: usize,
}
impl Zeroize for Records {
    fn zeroize(&mut self) {
        self.used.zeroize();
        self.position.zeroize();
        self.next.zeroize();
        self.name_bytes.zeroize();
    }
}
impl Drop for Records {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for Records {}

impl Records {
    pub(super) fn begin(&mut self, count: usize, words: &[u32]) -> Result<()> {
        if count < 12 || count > size_of_val(words) {
            return Err(Error::Crypto);
        }
        self.used = count;
        self.position = 0;
        self.next = 0;
        self.name_bytes = 0;
        Ok(())
    }
    pub(super) fn header(&mut self, words: &[u32]) -> Result<()> {
        if self.used > size_of_val(words)
            || self.position & 3 != 0
            || self.position.checked_add(12).is_none_or(|n| n > self.used)
        {
            return Err(Error::Crypto);
        }
        let words = words.get(self.position / 4..).ok_or(Error::Crypto)?;
        self.next =
            usize::try_from(*words.first().ok_or(Error::Crypto)?).map_err(|_| Error::Crypto)?;
        self.name_bytes =
            usize::try_from(*words.get(2).ok_or(Error::Crypto)?).map_err(|_| Error::Crypto)?;
        if self.name_bytes == 0 || self.name_bytes & 1 != 0 {
            return Err(Error::Crypto);
        }
        let end = self
            .position
            .checked_add(12)
            .and_then(|n| n.checked_add(self.name_bytes))
            .ok_or(Error::Crypto)?;
        if end > self.used {
            return Err(Error::Crypto);
        }
        if self.next == 0 {
            self.next = self.used;
        } else {
            if self.next & 3 != 0 || self.next < 12 + self.name_bytes {
                return Err(Error::Crypto);
            }
            self.next = self.position.checked_add(self.next).ok_or(Error::Crypto)?;
            if self.next.checked_add(12).is_none_or(|n| n > self.used) {
                return Err(Error::Crypto);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "directory_records_tests.rs"]
mod tests;
