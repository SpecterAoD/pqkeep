//! DE: Übersprungene Records nur in bereits gesperrten Slots befüllen.
//! EN: Populate skipped records only in already locked slots.
use super::{ConfidentialText, SkipReason};
use crate::{Error, Result};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// DE: Vertraulicher übersprungener Eintrag; Ausgabe explizit ausleihen.
/// EN: Confidential skipped entry; explicitly borrow for disclosure.
#[derive(Default, PartialEq, Eq)]
pub struct Skipped {
    pub(super) path: Option<ConfidentialText>,
    reason: Option<SkipReason>,
}
impl Skipped {
    /// DE/EN: Relativen verlustbehafteten Namen ausleihen / borrow relative lossy name.
    /// # Errors
    /// DE/EN: [`Error::Crypto`] bei leerem/ungültigem Record / empty or invalid record.
    pub fn path(&self) -> Result<&str> {
        self.path.as_ref().ok_or(Error::Crypto)?.expose()
    }
    /// DE/EN: Grund explizit ausleihen / explicitly read reason.
    /// # Errors
    /// DE/EN: [`Error::Crypto`] bei leerem Record / empty record.
    pub fn reason(&self) -> Result<SkipReason> {
        self.reason.ok_or(Error::Crypto)
    }
    pub(super) fn fill(&mut self, path: ConfidentialText, reason: SkipReason) -> Result<()> {
        if self.path.is_some() || self.reason.is_some() {
            return Err(Error::Crypto);
        }
        self.path = Some(path);
        self.reason = Some(reason);
        Ok(())
    }
    pub(super) fn copy_from(&mut self, source: &Self) -> Result<()> {
        let path = source.path.as_ref().ok_or(Error::Crypto)?.try_duplicate()?;
        self.fill(path, source.reason()?)
    }
}
impl Zeroize for Skipped {
    fn zeroize(&mut self) {
        self.path = None;
        self.reason = None;
    }
}
impl Drop for Skipped {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for Skipped {}
impl fmt::Debug for Skipped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Skipped([REDACTED])")
    }
}
