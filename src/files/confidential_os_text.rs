//! DE: Verlustbehaftete Namen direkt gesperrt zusammensetzen, ohne Cow/String-Staging.
//! EN: Assemble lossy names directly in locked storage without Cow/String staging.
use super::ConfidentialText;
use crate::{
    Error, Result,
    crypto::{SecretBytes, secret_state::SecretState},
};
#[cfg(any(not(windows), test))]
use std::ffi::OsStr;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Default)]
struct Position {
    read: usize,
    write: usize,
    valid: usize,
    skip: usize,
    pending: Option<u16>,
}
impl Drop for Position {
    fn drop(&mut self) {
        self.read.zeroize();
        self.write.zeroize();
        self.valid.zeroize();
        self.skip.zeroize();
        self.pending.zeroize();
    }
}
impl ZeroizeOnDrop for Position {}

#[cfg(not(windows))]
pub(super) fn joined_lossy(prefix: &str, name: &OsStr) -> Result<ConfidentialText> {
    if let Some(valid) = name.to_str() {
        return ConfidentialText::joined(prefix, valid);
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        bytes_lossy(prefix, name.as_bytes())
    }
    #[cfg(windows)]
    windows::wide_lossy(prefix, name)
}

#[cfg(windows)]
pub(super) fn joined_lossy_units(prefix: &str, units: &[u16]) -> Result<ConfidentialText> {
    windows::wide_lossy_units(prefix, units)
}

fn output(prefix: &str, units: usize) -> Result<SecretBytes> {
    let len = units
        .checked_mul(3)
        .and_then(|n| n.checked_add(prefix.len()))
        .ok_or(Error::MemoryLock)?;
    let mut out = SecretBytes::zeroed(len)?;
    out.expose_mut()[..prefix.len()].copy_from_slice(prefix.as_bytes());
    Ok(out)
}

#[cfg(unix)]
fn bytes_lossy(prefix: &str, bytes: &[u8]) -> Result<ConfidentialText> {
    let mut position = SecretState::new(Position::default())?;
    let state = position.get_mut();
    let mut out = output(prefix, bytes.len())?;
    state.write = prefix.len();
    while state.read < bytes.len() {
        let remaining = &bytes[state.read..];
        match std::str::from_utf8(remaining) {
            Ok(valid) => {
                state.valid = valid.len();
                state.skip = 0;
            }
            Err(error) => {
                state.valid = error.valid_up_to();
                state.skip = error.error_len().unwrap_or(remaining.len() - state.valid);
            }
        }
        out.expose_mut()[state.write..state.write + state.valid]
            .copy_from_slice(&remaining[..state.valid]);
        state.read += state.valid;
        state.write += state.valid;
        if state.skip > 0 {
            out.expose_mut()[state.write..state.write + 3].copy_from_slice("�".as_bytes());
            state.write += 3;
            state.read += state.skip;
        }
    }
    out.truncate(state.write);
    ConfidentialText::from_locked(out)
}

#[cfg(windows)]
#[path = "confidential_os_text_windows.rs"]
mod windows;

#[cfg(test)]
#[path = "confidential_os_text_tests.rs"]
mod tests;
