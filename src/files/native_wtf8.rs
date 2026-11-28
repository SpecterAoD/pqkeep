//! DE: Native UTF16-Sortierschlüssel direkt gesperrt wie OsString-WTF8 kodieren.
//! EN: Encode native UTF16 sort keys directly into locked OsString-compatible WTF8.
use crate::{
    Error, Result,
    crypto::{SecretBytes, secret_state::SecretState},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

struct State {
    bytes: SecretBytes,
    read: usize,
    write: usize,
    scalar: u32,
    valid: bool,
}
impl Drop for State {
    fn drop(&mut self) {
        self.bytes.zeroize();
        self.read.zeroize();
        self.write.zeroize();
        self.scalar.zeroize();
        self.valid.zeroize();
    }
}
impl ZeroizeOnDrop for State {}

pub(super) struct Key(SecretState<State>);
impl Key {
    fn prepare() -> Result<Self> {
        Ok(Self(SecretState::new(State {
            bytes: SecretBytes::zeroed(0)?,
            read: 0,
            write: 0,
            scalar: 0,
            valid: true,
        })?))
    }
    pub(super) fn from_units(units: &[u16]) -> Result<Self> {
        let mut out = Self::prepare()?;
        let state = out.0.get_mut();
        state.bytes = SecretBytes::zeroed(units.len().checked_mul(3).ok_or(Error::MemoryLock)?)?;
        while state.read < units.len() {
            state.scalar = u32::from(units[state.read]);
            state.read += 1;
            state.combine(units)?;
            state.encode()?;
        }
        state.bytes.truncate(state.write);
        Ok(out)
    }
    pub(super) fn bytes(&self) -> &[u8] {
        self.0.get().bytes.expose()
    }
    pub(super) fn text(&self) -> Result<Option<&str>> {
        if !self.0.get().valid {
            return Ok(None);
        }
        std::str::from_utf8(self.bytes())
            .map(Some)
            .map_err(|_| Error::Crypto)
    }
    pub(super) fn try_duplicate(&self) -> Result<Self> {
        let mut out = Self::prepare()?;
        out.0.get_mut().bytes = SecretBytes::from_slice(self.bytes())?;
        out.0.get_mut().valid = self.0.get().valid;
        Ok(out)
    }
}
impl State {
    fn combine(&mut self, units: &[u16]) -> Result<()> {
        if (0xd800..=0xdbff).contains(&self.scalar) {
            if units
                .get(self.read)
                .is_some_and(|unit| (0xdc00..=0xdfff).contains(unit))
            {
                self.scalar =
                    0x0001_0000 + ((self.scalar - 0xd800) << 10) + u32::from(units[self.read])
                        - 0xdc00;
                self.read = self.read.checked_add(1).ok_or(Error::MemoryLock)?;
            } else {
                self.valid = false;
            }
        } else if (0xdc00..=0xdfff).contains(&self.scalar) {
            self.valid = false;
        }
        Ok(())
    }
    fn byte(&mut self, value: u32) -> Result<()> {
        *self
            .bytes
            .expose_mut()
            .get_mut(self.write)
            .ok_or(Error::Crypto)? = u8::try_from(value).map_err(|_| Error::Crypto)?;
        self.write = self.write.checked_add(1).ok_or(Error::MemoryLock)?;
        Ok(())
    }
    fn encode(&mut self) -> Result<()> {
        // DE: Kein privates UTF8-Zwischenarray; einzelne Skalare sind ABI-/Compilergrenze.
        // EN: No private UTF8 scratch array; individual scalars are the ABI/compiler boundary.
        match self.scalar {
            0..=0x7f => self.byte(self.scalar)?,
            0x80..=0x7ff => {
                self.byte(0xc0 | (self.scalar >> 6))?;
                self.byte(0x80 | (self.scalar & 0x3f))?;
            }
            0x800..=0xffff => {
                self.byte(0xe0 | (self.scalar >> 12))?;
                self.byte(0x80 | ((self.scalar >> 6) & 0x3f))?;
                self.byte(0x80 | (self.scalar & 0x3f))?;
            }
            _ => {
                self.byte(0xf0 | (self.scalar >> 18))?;
                self.byte(0x80 | ((self.scalar >> 12) & 0x3f))?;
                self.byte(0x80 | ((self.scalar >> 6) & 0x3f))?;
                self.byte(0x80 | (self.scalar & 0x3f))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "native_wtf8_tests.rs"]
mod tests;
