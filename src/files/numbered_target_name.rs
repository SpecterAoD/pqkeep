//! DE: Nummerierte Zielnamen direkt in vorab gesperrtem Text erzeugen.
//! EN: Produce numbered target names directly in prelocked text.

use super::ConfidentialText;
use crate::{
    Error, Result,
    crypto::{SecretBytes, secret_state::SecretState},
};
use zeroize::{Zeroize, ZeroizeOnDrop};

struct State<'a> {
    stem: Option<&'a str>,
    extension: Option<&'a str>,
    outer: &'static str,
    value: u32,
    digits: [u8; 10],
    used: usize,
    cursor: usize,
    output: Option<SecretBytes>,
}
impl Zeroize for State<'_> {
    fn zeroize(&mut self) {
        self.stem = None;
        self.extension = None;
        self.outer = "";
        self.value.zeroize();
        self.digits.zeroize();
        self.used.zeroize();
        self.cursor.zeroize();
        self.output = None;
    }
}
impl Drop for State<'_> {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl ZeroizeOnDrop for State<'_> {}

fn split(name: &str) -> Option<(&str, &str)> {
    name.rsplit_once('.').filter(|(stem, _)| !stem.is_empty())
}

impl<'a> State<'a> {
    fn parts(&mut self, name: &'a str) {
        if let Some((stem, extension)) = name.strip_suffix(".pqkf").and_then(split) {
            self.stem = Some(stem);
            self.extension = Some(extension);
            self.outer = ".pqkf";
        } else if let Some((stem, extension)) = split(name) {
            self.stem = Some(stem);
            self.extension = Some(extension);
        } else {
            self.stem = Some(name);
        }
    }

    fn encode_number(&mut self) -> Result<()> {
        loop {
            let index = 9usize.checked_sub(self.used).ok_or(Error::Crypto)?;
            self.digits[index] = b'0' + u8::try_from(self.value % 10).map_err(|_| Error::Crypto)?;
            self.used += 1;
            self.value /= 10;
            if self.value == 0 {
                return Ok(());
            }
        }
    }

    fn append(&mut self, text: &[u8]) -> Result<()> {
        let end = self
            .cursor
            .checked_add(text.len())
            .ok_or(Error::MemoryLock)?;
        self.output
            .as_mut()
            .ok_or(Error::Crypto)?
            .expose_mut()
            .get_mut(self.cursor..end)
            .ok_or(Error::Crypto)?
            .copy_from_slice(text);
        self.cursor = end;
        Ok(())
    }

    fn write(&mut self) -> Result<()> {
        let stem = self.stem.ok_or(Error::Crypto)?;
        let extra = self.extension.map_or(0, |extension| extension.len() + 1);
        let len = stem
            .len()
            .checked_add(3)
            .and_then(|v| v.checked_add(self.used))
            .and_then(|v| v.checked_add(extra))
            .and_then(|v| v.checked_add(self.outer.len()))
            .ok_or(Error::MemoryLock)?;
        self.output = Some(SecretBytes::zeroed(len)?);
        self.append(stem.as_bytes())?;
        self.append(b" (")?;
        let end = self
            .cursor
            .checked_add(self.used)
            .ok_or(Error::MemoryLock)?;
        self.output
            .as_mut()
            .ok_or(Error::Crypto)?
            .expose_mut()
            .get_mut(self.cursor..end)
            .ok_or(Error::Crypto)?
            .copy_from_slice(&self.digits[10 - self.used..]);
        self.cursor = end;
        self.append(b")")?;
        if let Some(extension) = self.extension {
            self.append(b".")?;
            self.append(extension.as_bytes())?;
        }
        self.append(self.outer.as_bytes())
    }
}

pub(super) fn numbered(name: &str, number: u32) -> Result<ConfidentialText> {
    let mut state = SecretState::new(State {
        stem: None,
        extension: None,
        outer: "",
        value: 0,
        digits: [0; 10],
        used: 0,
        cursor: 0,
        output: None,
    })?;
    #[cfg(test)]
    tests::physical(&state);
    let state = state.get_mut();
    state.parts(name);
    state.value = number;
    state.encode_number()?;
    state.write()?;
    #[cfg(test)]
    tests::record(state);
    ConfidentialText::from_locked(state.output.take().ok_or(Error::Crypto)?)
}

#[cfg(test)]
#[path = "numbered_target_name_tests.rs"]
mod tests;
