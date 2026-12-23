//! Files as PQKeep would hand them over, without a file system: sources, checking targets, length-prefixed inputs.

use crate::byte;
use std::hint::black_box;
use std::io::{self, Read, Write};
use zeroize::Zeroize;

pub const PLAIN: (u8, u8) = (0x2E, 9);
/// Two full 64 KiB chunks and one byte.
pub const PLAIN_LEN: usize = 131_073;

/// Part `index` of the external file (u32 little endian length, then the bytes).
pub fn part(mut external: &[u8], index: usize) -> &[u8] {
    for _ in 0..index {
        external = &external[4 + length(external)..];
    }
    &external[4..4 + length(external)]
}

fn length(data: &[u8]) -> usize {
    u32::from_le_bytes(data[..4].try_into().unwrap()) as usize
}

/// The plaintext, generated on the fly.
pub struct Plain {
    pub at: usize,
    pub len: usize,
}

impl Read for Plain {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = buf.len().min(self.len - self.at);
        for b in &mut buf[..count] {
            // Volatile: no vectorised copy of the pattern in between.
            unsafe { core::ptr::write_volatile(b, byte(PLAIN.0, PLAIN.1, self.at)) };
            self.at += 1;
        }
        Ok(count)
    }
}

/// Accepts exactly the plaintext.
pub struct PlainSink {
    pub at: usize,
    pub same: bool,
}

impl Write for PlainSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for b in buf {
            self.same &= *b == byte(PLAIN.0, PLAIN.1, self.at);
            self.at += 1;
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Accepts exactly `expected` (public data).
pub struct Same<'a> {
    pub expected: &'a [u8],
    pub same: bool,
}

impl Same<'_> {
    pub fn complete(&self) -> bool {
        self.same && self.expected.is_empty()
    }
}

impl Write for Same<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let count = buf.len().min(self.expected.len());
        self.same &= count == buf.len() && buf[..count] == self.expected[..count];
        self.expected = &self.expected[count..];
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `data` with the lowest bit of the last byte flipped: the damage shows only after plaintext was released.
#[derive(Debug)]
pub struct Damaged<'a>(pub &'a [u8]);

impl Read for Damaged<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.0.read(buf)?;
        if count > 0 && self.0.is_empty() {
            buf[count - 1] ^= 1;
        }
        Ok(count)
    }
}

/// PQKeep's copy loop; its buffer is ours, so we wipe it.
pub fn copy(mut source: impl Read, mut target: impl Write) -> io::Result<()> {
    let mut buffer = [0u8; 16384];
    let result = loop {
        match source.read(&mut buffer) {
            Ok(0) => break Ok(()),
            Ok(count) => {
                if let Err(e) = target.write_all(&buffer[..count]) {
                    break Err(e);
                }
            }
            Err(e) => break Err(e),
        }
    };
    black_box(&mut buffer).zeroize();
    result
}
