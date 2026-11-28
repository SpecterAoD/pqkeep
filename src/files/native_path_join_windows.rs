//! DE: Verbatim-Komponenten wie std neu aufbauen, direkt in gesperrten UTF16-Speicher.
//! EN: Rebuild verbatim components like std, directly in protected UTF16 storage.
//! DE/EN: Branch semantics: rust-lang/rust `library/std/src/path.rs::_push`,
//! `sys/path/windows_prefix.rs`; MIT OR Apache-2.0. Parent dot components are preserved.
use super::{ALT, COLON, NativePath, SEP, VERBATIM};
use crate::{Error, Result, crypto::secret_state::SecretState};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Default)]
struct Cursor {
    read: usize,
    write: usize,
    start: usize,
    separator: bool,
}
impl Drop for Cursor {
    fn drop(&mut self) {
        self.read.zeroize();
        self.write.zeroize();
        self.start.zeroize();
        self.separator.zeroize();
    }
}
impl ZeroizeOnDrop for Cursor {}

impl Cursor {
    fn prefix(&mut self, base: &[u16]) {
        self.read = 4;
        if base.get(4..7) == Some(&[85, 78, 67])
            && base
                .get(7)
                .is_some_and(|unit| *unit == SEP || *unit == ALT && slash_unc())
        {
            self.read = 8;
            while self.read < base.len() && base[self.read] != SEP {
                self.read += 1;
            }
            self.start = self.read;
            if self.read < base.len() {
                self.read += 1;
                while self.read < base.len() && base[self.read] != SEP {
                    self.read += 1;
                }
                if self.read == self.start + 1 {
                    self.read = self.start;
                }
            }
        } else if base
            .get(4)
            .is_some_and(|unit| (65..=90).contains(unit) || (97..=122).contains(unit))
            && base.get(5) == Some(&COLON)
            && base
                .get(6)
                .is_none_or(|unit| *unit == SEP || *unit == ALT && slash_drive())
        {
            self.read = 6;
        } else {
            while self.read < base.len() && base[self.read] != SEP {
                self.read += 1;
            }
        }
        self.write = self.read;
        // DE: std::Prefix::is_drive meint nur Disk, NICHT VerbatimDisk.
        // EN: std::Prefix::is_drive matches Disk only, NOT VerbatimDisk.
        self.separator = true;
    }

    fn rebuild(&mut self, base: &[u16], target: &mut [u16]) {
        self.prefix(base);
        target[..self.write].copy_from_slice(&base[..self.read]);
        if base
            .get(self.read)
            .is_some_and(|unit| [SEP, ALT].contains(unit))
        {
            target[self.write] = SEP;
            self.write += 1;
            self.read += 1;
            self.separator = false;
        }
        while self.read < base.len() {
            self.start = self.read;
            while self.read < base.len() && base[self.read] != SEP {
                self.read += 1;
            }
            if self.read != self.start {
                self.append(&base[self.start..self.read], target);
            }
            if self.read < base.len() {
                self.read += 1;
            }
        }
    }

    fn append(&mut self, part: &[u16], target: &mut [u16]) {
        if self.separator {
            target[self.write] = SEP;
            self.write += 1;
        }
        target[self.write..self.write + part.len()].copy_from_slice(part);
        self.write += part.len();
        self.separator = true;
    }
}

pub(super) fn joined(base: &[u16], name: &[u16]) -> Result<NativePath> {
    if name.is_empty()
        || name == [46]
        || name == [46, 46]
        || name.iter().any(|unit| [SEP, ALT, COLON].contains(unit))
    {
        return Err(Error::InvalidInput { field: "path" });
    }
    let mut cursor = SecretState::new(Cursor::default())?;
    let capacity = base
        .len()
        .checked_add(name.len())
        .and_then(|n| n.checked_add(1))
        .ok_or(Error::MemoryLock)?;
    let mut output = NativePath::prepare()?;
    output.allocate(capacity)?;
    let target = output.0.get_mut().0.expose_mut();
    let state = cursor.get_mut();
    if base.starts_with(VERBATIM) {
        state.rebuild(base, target);
    } else {
        target[..base.len()].copy_from_slice(base);
        state.write = base.len();
        state.separator = !(base.is_empty()
            || base.last().is_some_and(|unit| [SEP, ALT].contains(unit))
            || base.len() == 2
                && base[1] == COLON
                && ((65..=90).contains(&base[0]) || (97..=122).contains(&base[0])));
    }
    state.append(name, target);
    target[state.write] = 0;
    output.0.get_mut().0.truncate(state.write + 1);
    Ok(output)
}

// DE: Nur öffentliche Konstanten an std geben; nie private Pfade/UTF16-Zwischenowner.
// EN: Pass only public constants to std; never private paths or intermediate UTF16 owners.
// DE: Rust1.100 erkennt C:/ im Verbatim-Präfix anders als MSRV1.88/1.99.
// EN: Rust1.100 interprets C:/ in a verbatim prefix differently from MSRV1.88/1.99.
fn slash_drive() -> bool {
    use std::path::{Component, Path, Prefix};
    matches!(Path::new(r"\\?\C:/").components().next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::VerbatimDisk(_)))
}

fn slash_unc() -> bool {
    use std::path::{Component, Path, Prefix};
    matches!(Path::new(r"\\?\UNC/host\share").components().next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::VerbatimUNC(_, _)))
}
