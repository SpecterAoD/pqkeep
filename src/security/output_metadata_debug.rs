//! DE: Private Debug-Expansionsarrays durch öffentliche Unicodebereiche ersetzen.
//! EN: Replace private debug expansion arrays with public Unicode ranges.
use super::{HEX, State as Output, unavailable, write_parts};
use std::{io, str::CharIndices};
use zeroize::Zeroize;

include!(concat!(env!("OUT_DIR"), "/debug_escape.rs"));

pub(super) struct State<'a> {
    source: Option<&'a str>,
    iterator: CharIndices<'a>,
    current: Option<(usize, char)>,
    start: usize,
    end: usize,
    lower: usize,
    upper: usize,
    middle: usize,
}
impl Zeroize for State<'_> {
    fn zeroize(&mut self) {
        self.source = None;
        self.iterator = "".char_indices();
        self.current.zeroize();
        self.start.zeroize();
        self.end.zeroize();
        self.lower.zeroize();
        self.upper.zeroize();
        self.middle.zeroize();
    }
}
impl<'a> State<'a> {
    pub(super) fn empty() -> Self {
        Self {
            source: None,
            iterator: "".char_indices(),
            current: None,
            start: 0,
            end: 0,
            lower: 0,
            upper: 0,
            middle: 0,
        }
    }

    fn bind(&mut self, source: &'a str) {
        self.source = Some(source);
        self.iterator = source.char_indices();
    }

    fn advance(&mut self) -> io::Result<bool> {
        self.current.zeroize();
        self.current = self.iterator.next();
        if let Some((index, scalar)) = self.current {
            self.end = index
                .checked_add(scalar.len_utf8())
                .ok_or_else(unavailable)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn needs_escape(&mut self) -> bool {
        let Some((_, scalar)) = self.current else {
            return false;
        };
        if matches!(scalar, '\0' | '\n' | '\r' | '\t' | '\\' | '"') {
            return true;
        }
        self.lower = 0;
        self.upper = UNICODE_ESCAPES.len();
        while self.lower < self.upper {
            self.middle = self.lower + (self.upper - self.lower) / 2;
            if u32::from(scalar) < UNICODE_ESCAPES[self.middle].0 {
                self.upper = self.middle;
            } else if u32::from(scalar) > UNICODE_ESCAPES[self.middle].1 {
                self.lower = self.middle + 1;
            } else {
                return true;
            }
        }
        false
    }
}

impl<'a, W: io::Write> Output<'a, W> {
    pub(super) fn debug_string(&mut self, source: &'a str) -> io::Result<()> {
        self.ready()?;
        self.debug.bind(source);
        self.write(b"\"")?;
        while self.debug.advance()? {
            if self.debug.needs_escape() {
                self.debug_raw(self.debug.current.ok_or_else(unavailable)?.0)?;
                self.debug_escape()?;
                self.debug.start = self.debug.end;
            }
        }
        self.debug_raw(source.len())?;
        self.write(b"\"")?;
        self.debug.zeroize();
        Ok(())
    }

    fn debug_raw(&mut self, end: usize) -> io::Result<()> {
        let source = self.debug.source.ok_or_else(unavailable)?;
        let bytes = source
            .as_bytes()
            .get(self.debug.start..end)
            .ok_or_else(unavailable)?;
        self.write(bytes)
    }

    fn debug_escape(&mut self) -> io::Result<()> {
        match self.debug.current.ok_or_else(unavailable)?.1 {
            '\0' => return self.write(b"\\0"),
            '\n' => return self.write(b"\\n"),
            '\r' => return self.write(b"\\r"),
            '\t' => return self.write(b"\\t"),
            '\\' => return self.write(b"\\\\"),
            '"' => return self.write(b"\\\""),
            scalar => self.number = u64::from(u32::from(scalar)),
        }
        self.cursor = self.digits.len();
        loop {
            self.cursor = self.cursor.checked_sub(1).ok_or_else(unavailable)?;
            self.digits[self.cursor] =
                HEX[usize::try_from(self.number & 15).map_err(|_| unavailable())?];
            self.number >>= 4;
            if self.number == 0 {
                break;
            }
        }
        self.write(b"\\u{")?;
        write_parts(
            &mut self.output,
            &mut self.poisoned,
            &self.digits[self.cursor..],
        )?;
        self.write(b"}")?;
        self.digits.zeroize();
        self.cursor.zeroize();
        Ok(())
    }
}

#[cfg(test)]
#[path = "output_metadata_debug_tests.rs"]
mod tests;
