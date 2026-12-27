//! Character copies in secret memory.
use crate::Result;
use crate::crypto::guarded;
use secretrun::SecretWorkspace;

pub(super) fn chars(iter: impl Iterator<Item = char> + Clone) -> Result<SecretWorkspace<char>> {
    let mut out = guarded::zeroed(iter.clone().count())?;
    for (slot, ch) in out.expose_mut().iter_mut().zip(iter) {
        *slot = ch;
    }
    Ok(out)
}
