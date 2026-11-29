//! DE: Bewusste Metadatenausgabe mit vorab gesperrtem Zahlen-/Escape-/Cursorzustand.
//! EN: Explicit metadata disclosure with prelocked number/escape/cursor state.
use std::io::{self, Write};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Result, crypto::secret_state::SecretState};

const HEX: &[u8; 16] = b"0123456789abcdef";

#[path = "output_metadata_debug.rs"]
mod debug;

struct State<'a, W: Write> {
    output: Option<&'a mut W>,
    number: u64,
    cursor: usize,
    start: usize,
    digits: [u8; 20],
    escape: [u8; 6],
    poisoned: bool,
    debug: debug::State<'a>,
}

impl<W: Write> Zeroize for State<'_, W> {
    fn zeroize(&mut self) {
        self.output = None;
        self.number.zeroize();
        self.cursor.zeroize();
        self.start.zeroize();
        self.digits.zeroize();
        self.escape.zeroize();
        self.poisoned.zeroize();
        self.debug.zeroize();
    }
}
impl<W: Write> Drop for State<'_, W> {
    fn drop(&mut self) {
        self.zeroize();
    }
}
impl<W: Write> ZeroizeOnDrop for State<'_, W> {}

/// DE: Autorisierte Metadaten ohne gewöhnliche Format-/Zahlen-/Escape-Puffer ausgeben.
/// EN: Disclose authorized metadata without ordinary formatting/number/escape buffers.
///
/// DE: Erst nach Authentisierung verwenden. Caller verantwortet seine Eingaben und
/// den Zielwriter; dessen eigene Puffer werden hier nicht nachträglich gesperrt.
/// EN: Use only after authentication. The caller owns input and destination policy;
/// this does not retrospectively protect an external writer's own buffers.
pub struct DisclosureWriter<'a, W: Write>(SecretState<State<'a, W>>);

impl<'a, W: Write> DisclosureWriter<'a, W> {
    /// DE: Vollständigen leeren Record vor Zielzuweisung und erster Ausgabe sperren.
    /// EN: Lock the complete empty record before assigning the sink or writing.
    /// # Errors
    /// DE/EN: [`crate::Error::MemoryLock`] bei Sperrverweigerung / when locking is denied.
    pub fn new(output: &'a mut W) -> Result<Self> {
        let mut state = SecretState::new(State {
            output: None,
            number: 0,
            cursor: 0,
            start: 0,
            digits: [0; 20],
            escape: [0; 6],
            poisoned: false,
            debug: debug::State::empty(),
        })?;
        state.get_mut().output = Some(output);
        Ok(Self(state))
    }

    /// DE: Geschützte Quelle direkt ausleihen; kein Format-/LineWriter-Zwischenpuffer.
    /// EN: Borrow the protected source directly, without formatting/LineWriter staging.
    /// # Errors
    /// DE/EN: Ausgabe- oder vergifteter Zustand / output failure or poisoned state.
    pub fn write_text(&mut self, text: &str) -> io::Result<()> {
        self.0.get_mut().write(text.as_bytes())
    }

    /// DE: Dezimalzahl ausschließlich im gesperrten Record kodieren.
    /// EN: Encode a decimal integer entirely in the locked record.
    /// # Errors
    /// DE/EN: Ausgabe- oder vergifteter Zustand / output failure or poisoned state.
    pub fn write_u64(&mut self, value: u64) -> io::Result<()> {
        self.0.get_mut().decimal(value)
    }

    /// DE: UTF8 als JSON-String ausleihen; Kontrollzeichen im gesperrten Scratch escapen.
    /// EN: Borrow UTF8 as a JSON string; escape controls in locked scratch.
    /// # Errors
    /// DE/EN: Ausgabe- oder vergifteter Zustand / output failure or poisoned state.
    pub fn write_json_string(&mut self, value: &str) -> io::Result<()> {
        self.0.get_mut().json(value.as_bytes())
    }

    /// DE: Wie str-Debug zitieren; Quelle/Cursor/Hex-Scratch vor Nutzung gesperrt.
    /// EN: Quote like str Debug with source/cursor/hex scratch locked before use.
    /// DE: Quellowner bis nach Writer-Drop behalten, auch nach einem Fehler.
    /// EN: Retain the source owner until after writer drop, including on error.
    /// # Errors
    /// DE/EN: Ausgabe- oder vergifteter Zustand / output failure or poisoned state.
    pub fn write_debug_string(&mut self, value: &'a str) -> io::Result<()> {
        let state = self.0.get_mut();
        let result = state.debug_string(value);
        if result.is_err() {
            state.poisoned = true;
        }
        result
    }

    /// DE: Ziel flushen; nach jedem Fehler weitere Ausgabe verweigern.
    /// EN: Flush the destination; refuse further output after any failure.
    /// # Errors
    /// DE/EN: Flushfehler oder vergifteter Zustand / flush failure or poisoned state.
    pub fn flush(&mut self) -> io::Result<()> {
        let state = self.0.get_mut();
        state.ready()?;
        state.poisoned = true;
        state
            .output
            .as_deref_mut()
            .ok_or_else(unavailable)?
            .flush()?;
        state.poisoned = false;
        Ok(())
    }
}

fn unavailable() -> io::Error {
    io::Error::other("protected output unavailable")
}

fn write_parts<W: Write>(
    output: &mut Option<&mut W>,
    poisoned: &mut bool,
    bytes: &[u8],
) -> io::Result<()> {
    if *poisoned {
        return Err(unavailable());
    }
    // DE: Auch Panic/Unwind darf keinen erneut benutzbaren Teilzustand hinterlassen.
    // EN: A panic/unwind must not leave a reusable partial state either.
    *poisoned = true;
    output
        .as_deref_mut()
        .ok_or_else(unavailable)?
        .write_all(bytes)?;
    *poisoned = false;
    Ok(())
}

impl<W: Write> State<'_, W> {
    fn ready(&self) -> io::Result<()> {
        if self.poisoned || self.output.is_none() {
            Err(unavailable())
        } else {
            Ok(())
        }
    }

    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        write_parts(&mut self.output, &mut self.poisoned, bytes)
    }

    fn decimal(&mut self, value: u64) -> io::Result<()> {
        self.ready()?;
        self.number = value;
        self.cursor = self.digits.len();
        loop {
            self.cursor -= 1;
            self.digits[self.cursor] =
                u8::try_from(self.number % 10).map_err(|_| unavailable())? + b'0';
            self.number /= 10;
            if self.number == 0 {
                break;
            }
        }
        write_parts(
            &mut self.output,
            &mut self.poisoned,
            &self.digits[self.cursor..],
        )?;
        self.digits.zeroize();
        self.cursor.zeroize();
        Ok(())
    }

    fn escaped(&mut self, byte: u8) -> io::Result<()> {
        match byte {
            b'"' => return self.write(b"\\\""),
            b'\\' => return self.write(b"\\\\"),
            8 => return self.write(b"\\b"),
            9 => return self.write(b"\\t"),
            10 => return self.write(b"\\n"),
            12 => return self.write(b"\\f"),
            13 => return self.write(b"\\r"),
            _ => {}
        }
        self.escape[..4].copy_from_slice(b"\\u00");
        self.escape[4] = HEX[usize::from(byte >> 4)];
        self.escape[5] = HEX[usize::from(byte & 15)];
        write_parts(&mut self.output, &mut self.poisoned, &self.escape)?;
        self.escape.zeroize();
        Ok(())
    }

    fn json(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.ready()?;
        self.cursor = 0;
        self.start = 0;
        self.write(b"\"")?;
        while self.cursor < bytes.len() {
            if bytes[self.cursor] < 32 || matches!(bytes[self.cursor], b'"' | b'\\') {
                self.write(&bytes[self.start..self.cursor])?;
                self.escaped(bytes[self.cursor])?;
                self.start = self.cursor + 1;
            }
            self.cursor += 1;
        }
        self.write(&bytes[self.start..])?;
        self.write(b"\"")?;
        self.cursor.zeroize();
        self.start.zeroize();
        Ok(())
    }
}

#[cfg(test)]
#[path = "output_metadata_tests.rs"]
mod tests;
