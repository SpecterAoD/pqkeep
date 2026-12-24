//! DE: Eingabe-Scratch vor erstem Read sperren. EN: Lock input scratch before reading.

use pqkeep::crypto::SecretBytes;
use std::io;
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    Text { len: usize, repeat: u16 },
    Backspace(u16),
    Finish,
    Cancel,
    Ignore,
}

pub(super) struct Input {
    scratch: SecretBytes,
}

impl Input {
    pub(super) fn new() -> pqkeep::Result<Self> {
        Ok(Self {
            scratch: SecretBytes::zeroed(4)?,
        })
    }

    pub(super) fn text(&self, len: usize) -> &[u8] {
        &self.scratch.expose()[..len]
    }

    pub(super) fn next(&mut self) -> io::Result<Action> {
        self.scratch.expose_mut().zeroize();
        super::terminal_input_linux::next(self.scratch.expose_mut())
    }
}

#[cfg(test)]
#[path = "terminal_input_tests.rs"]
mod tests;
