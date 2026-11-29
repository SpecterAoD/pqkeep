//! DE: UTF16-Ersatzzeichen ohne privaten decode_utf16-Zwischeniterator.
//! EN: UTF16 replacement without a private `decode_utf16` intermediate iterator.
use super::{ConfidentialText, Error, Position, Result, SecretState, output};
use crate::files::locked_wide::LockedWide;

pub(super) fn wide_lossy(prefix: &str, source: &std::ffi::OsStr) -> Result<ConfidentialText> {
    wide_source(prefix, LockedWide::new(source)?)
}

pub(super) fn wide_lossy_units(prefix: &str, units: &[u16]) -> Result<ConfidentialText> {
    wide_source(prefix, LockedWide::from_units(units)?)
}

fn wide_source(prefix: &str, mut source: LockedWide<'_>) -> Result<ConfidentialText> {
    let mut position = SecretState::new(Position::default())?;
    let state = position.get_mut();
    let mut out = output(prefix, source.len())?;
    state.write = prefix.len();
    while let Some(c) = next_scalar(&mut source, state)? {
        state.write += c.encode_utf8(&mut out.expose_mut()[state.write..]).len();
    }
    out.truncate(state.write);
    ConfidentialText::from_locked(out)
}

fn next_scalar(source: &mut LockedWide<'_>, state: &mut Position) -> Result<Option<char>> {
    let first = match state.pending.take() {
        Some(unit) => Some(unit),
        None => source.next_unit()?,
    };
    let Some(first) = first else {
        return Ok(None);
    };
    if (0xd800..=0xdbff).contains(&first) {
        match source.next_unit()? {
            Some(second) if (0xdc00..=0xdfff).contains(&second) => {
                let scalar =
                    0x0001_0000 + ((u32::from(first) - 0xd800) << 10) + u32::from(second) - 0xdc00;
                return char::from_u32(scalar).map(Some).ok_or(Error::Crypto);
            }
            other => state.pending = other,
        }
        return Ok(Some(char::REPLACEMENT_CHARACTER));
    }
    if (0xdc00..=0xdfff).contains(&first) {
        return Ok(Some(char::REPLACEMENT_CHARACTER));
    }
    char::from_u32(u32::from(first))
        .map(Some)
        .ok_or(Error::Crypto)
}
