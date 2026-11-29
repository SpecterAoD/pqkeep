//! DE: Exakte öffentliche Debug-Referenz und echte lebende Cursor-/Scratch-Sperren.
//! EN: Exact public debug oracle and actual live cursor/scratch locks.
#![allow(clippy::unwrap_used)]
use super::*;
#[cfg(windows)]
use crate::crypto::secret_state::SecretState;
use crate::{
    hardening::memlock, locked_owner_test_support::locked, security::output::DisclosureWriter,
};
use std::io::Write;

struct Probe {
    bytes: Vec<u8>,
    start: usize,
    len: usize,
    calls: usize,
    fail_at: Option<usize>,
    #[cfg(windows)]
    query: SecretState<pqkeep_platform::memory_fixture::MemoryLockQuery>,
}
impl Probe {
    fn new(fail_at: Option<usize>) -> Self {
        Self {
            bytes: Vec::new(),
            start: 0,
            len: 0,
            calls: 0,
            fail_at,
            #[cfg(windows)]
            query: SecretState::new(pqkeep_platform::memory_fixture::MemoryLockQuery::empty())
                .unwrap(),
        }
    }

    fn observe(&mut self) {
        assert_ne!(self.start, 0);
        assert!(memlock::is_locked(self.start));
        assert!(memlock::is_locked(self.start + self.len - 1));
        #[cfg(target_os = "linux")]
        {
            assert!(crate::locked_owner_test_support::own_mapping_locked(
                self.start
            ));
            assert!(crate::locked_owner_test_support::own_mapping_locked(
                self.start + self.len - 1
            ));
        }
        #[cfg(windows)]
        {
            for offset in (0..self.len).step_by(region::page::size()) {
                assert!(self.query.get_mut().is_locked(self.start + offset).unwrap());
            }
            assert!(
                self.query
                    .get_mut()
                    .is_locked(self.start + self.len - 1)
                    .unwrap()
            );
        }
    }
}
impl Write for Probe {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.observe();
        self.calls += 1;
        if self.fail_at == Some(self.calls) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn bind_probe(writer: &mut DisclosureWriter<'_, Probe>) {
    let state = writer.0.get();
    locked(&state.debug);
    locked(&state.debug.source);
    locked(&state.debug.iterator);
    locked(&state.debug.current);
    locked(&state.digits);
    let start = std::ptr::from_ref(state).addr();
    let len = size_of_val(state);
    let sink = writer.0.get_mut().output.as_deref_mut().unwrap();
    sink.start = start;
    sink.len = len;
}

#[test]
fn actual_debug_records_remain_physically_locked_during_callbacks_then_clear() {
    let mut sink = Probe::new(None);
    let mut writer = DisclosureWriter::new(&mut sink).unwrap();
    bind_probe(&mut writer);
    writer.write_debug_string("public\n\u{202e}😀").unwrap();
    let state = writer.0.get();
    locked(&state.debug);
    assert!(state.debug.source.is_none());
    assert!(state.debug.current.is_none());
    assert_eq!(state.debug.iterator.as_str(), "");
    assert_eq!(state.debug.start, 0);
    assert_eq!(state.debug.end, 0);
    assert_eq!(state.debug.lower, 0);
    assert_eq!(state.debug.upper, 0);
    assert_eq!(state.debug.middle, 0);
    assert_eq!(state.number, 0);
    assert!(state.digits.iter().all(|v| *v == 0));
    assert!(state.output.as_deref().unwrap().calls > 0);
}

#[test]
fn every_unicode_scalar_matches_std_string_debug_without_private_expansion_array() {
    let source: String = (0..=0x0010_ffff).filter_map(char::from_u32).collect();
    let expected = format!("{source:?}");
    let mut out = Vec::new();
    {
        let mut writer = DisclosureWriter::new(&mut out).unwrap();
        writer.write_debug_string(&source).unwrap();
    }
    let mismatch = out
        .iter()
        .zip(expected.as_bytes())
        .position(|(a, b)| a != b);
    assert_eq!(mismatch, None, "public debug oracle byte mismatch");
    assert_eq!(out.len(), expected.len());
}

#[test]
fn repeated_debug_calls_preserve_quotes_controls_graphemes_and_original_utf8() {
    let sources = [
        "",
        "'\"\\",
        "\0\n\t\r",
        "a\u{301}",
        "\u{301}",
        "日本語😀",
        "a\u{202e}b",
    ];
    let mut out = Vec::new();
    let mut expected = Vec::new();
    {
        let mut writer = DisclosureWriter::new(&mut out).unwrap();
        for source in sources {
            writer.write_debug_string(source).unwrap();
            writer.write_text("\n").unwrap();
            writeln!(expected, "{source:?}").unwrap();
        }
    }
    assert_eq!(out, expected);
}

#[test]
fn debug_write_errors_retain_locked_source_and_refuse_further_callbacks() {
    for fail_at in [1, 2, 3] {
        let mut sink = Probe::new(Some(fail_at));
        let mut writer = DisclosureWriter::new(&mut sink).unwrap();
        bind_probe(&mut writer);
        assert!(writer.write_debug_string("public\u{202e}").is_err());
        let before = writer.0.get().output.as_deref().unwrap().calls;
        assert!(writer.0.get().poisoned);
        assert!(writer.write_text("public fixture").is_err());
        assert!(writer.write_u64(7).is_err());
        assert!(writer.write_debug_string("public fixture").is_err());
        assert!(writer.flush().is_err());
        assert_eq!(writer.0.get().output.as_deref().unwrap().calls, before);
    }
}
