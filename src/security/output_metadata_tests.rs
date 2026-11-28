//! DE: Echte gesperrte Formatierzustände, Referenzbytes, Fehler und Verweigerung.
//! EN: Actual locked formatting states, reference bytes, failures and refusal.
#![allow(clippy::unwrap_used)]
use super::*;
use crate::locked_owner_test_support::{isolated_test, locked};
use std::fmt::Write as _;

#[derive(Default)]
struct Sink {
    bytes: Vec<u8>,
    calls: usize,
    fail: bool,
    panic: bool,
}
impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.panic {
            std::panic::resume_unwind(Box::new(()));
        }
        if self.fail {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.calls += 1;
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

fn physical<W: Write>(writer: &DisclosureWriter<'_, W>) {
    let state = writer.0.get();
    locked(state);
    locked(&state.output);
    locked(&state.number);
    locked(&state.cursor);
    locked(&state.start);
    locked(&state.digits);
    locked(&state.escape);
    locked(&state.poisoned);
    #[cfg(windows)]
    {
        let mut query =
            SecretState::new(pqkeep_platform::memory_fixture::MemoryLockQuery::empty()).unwrap();
        let start = std::ptr::from_ref(state).addr();
        for offset in (0..size_of_val(state)).step_by(region::page::size()) {
            assert!(query.get_mut().is_locked(start + offset).unwrap());
        }
        assert!(
            query
                .get_mut()
                .is_locked(start + size_of_val(state) - 1)
                .unwrap()
        );
    }
}

#[test]
fn complete_actual_state_is_locked_movable_and_wiped_before_release() {
    let mut sink = Sink::default();
    let mut writer = DisclosureWriter::new(&mut sink).unwrap();
    writer.write_u64(u64::MAX).unwrap();
    writer.write_json_string("public\0fixture").unwrap();
    physical(&writer);
    let mut moved = Box::new(writer);
    physical(&moved);
    assert!(moved.0.get().digits.iter().all(|b| *b == 0));
    assert!(moved.0.get().escape.iter().all(|b| *b == 0));
    moved.0.get_mut().number = 7;
    moved.0.get_mut().digits.fill(3);
    moved.0.get_mut().escape.fill(5);
    moved.0.get_mut().zeroize();
    physical(&moved);
    assert_eq!(moved.0.get().number, 0);
    assert!(moved.0.get().output.is_none());
    assert!(moved.0.get().digits.iter().all(|b| *b == 0));
    assert!(moved.0.get().escape.iter().all(|b| *b == 0));
    assert!(moved.write_text("public fixture").is_err());
}

#[test]
fn decimal_output_matches_std_across_small_values_powers_and_full_width_samples() {
    let mut values: Vec<u64> = (0..=u64::from(u16::MAX)).collect();
    values.extend([u64::MAX, u64::MAX - 1, 1 << 63]);
    for power in 0..=19 {
        let value = 10u64.pow(power);
        values.extend([value - 1, value, value.saturating_add(1)]);
    }
    let mut sample = 7u64;
    for _ in 0..10_000 {
        sample = sample
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        values.push(sample);
    }
    let mut out = Vec::new();
    {
        let mut writer = DisclosureWriter::new(&mut out).unwrap();
        for value in &values {
            writer.write_u64(*value).unwrap();
            writer.write_text("\n").unwrap();
        }
    }
    let mut expected = String::new();
    for value in &values {
        writeln!(expected, "{value}").unwrap();
    }
    assert_eq!(out, expected.as_bytes());
}

#[test]
fn json_escaping_matches_serde_for_every_unicode_scalar_and_ascii_control() {
    let source: String = (0..=0x0010_ffff).filter_map(char::from_u32).collect();
    let mut out = Vec::new();
    {
        let mut writer = DisclosureWriter::new(&mut out).unwrap();
        writer.write_json_string(&source).unwrap();
        physical(&writer);
    }
    assert_eq!(out, serde_json::to_vec(&source).unwrap());
    let decoded: String = serde_json::from_slice(&out).unwrap();
    assert_eq!(decoded, source);
}

#[test]
fn write_flush_and_unwind_failures_poison_state_without_repeating_callbacks() {
    for (fail, panic) in [(true, false), (false, true), (false, false)] {
        let mut sink = Sink {
            fail,
            panic,
            ..Sink::default()
        };
        let mut writer = DisclosureWriter::new(&mut sink).unwrap();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if fail || panic {
                writer.write_u64(u64::MAX)
            } else {
                writer.flush()
            }
        }));
        assert!(matches!(result, Err(_) | Ok(Err(_))));
        assert!(writer.0.get().poisoned);
        assert!(writer.write_u64(7).is_err());
        assert!(writer.write_json_string("public fixture").is_err());
        assert!(writer.write_text("public fixture").is_err());
        assert!(writer.flush().is_err());
        assert_eq!(writer.0.get().output.as_deref().unwrap().calls, 1);
        physical(&writer);
    }
}

#[test]
fn actual_writer_cleanup_and_unwind_run_in_a_bounded_own_child() {
    isolated_test(
        "security::output::metadata::tests::cleanup_child",
        "PQKEEP_DISCLOSURE_CLEANUP_CHILD",
    );
}

#[test]
#[ignore = "DE/EN: Nur begrenztes eigenes Kind / bounded own child only"]
fn cleanup_child() {
    assert_eq!(
        std::env::var("PQKEEP_DISCLOSURE_CLEANUP_CHILD").unwrap(),
        "1"
    );
    drop(DisclosureWriter::new(&mut Sink::default()).unwrap());
    let baseline = snapshot();
    let result = std::panic::catch_unwind(|| {
        let mut sink = Sink::default();
        let mut writer = DisclosureWriter::new(&mut sink).unwrap();
        writer.write_u64(u64::MAX).unwrap();
        physical(&writer);
        std::panic::resume_unwind(Box::new(()));
    });
    assert!(result.is_err());
    assert_eq!(snapshot(), baseline);
}

fn snapshot() -> (usize, usize) {
    let pages = crate::hardening::memlock::stats().locked_pages;
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let bytes = status
            .lines()
            .find_map(|line| line.strip_prefix("VmLck:"))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse::<usize>()
            .unwrap()
            * 1024;
        (pages, bytes)
    }
    #[cfg(not(target_os = "linux"))]
    {
        (pages, 0)
    }
}

#[cfg(target_os = "linux")]
#[test]
fn actual_factory_denial_precedes_output_and_preserves_parent_limits() {
    use rustix::process::{Resource, getrlimit};
    let before = getrlimit(Resource::Memlock);
    isolated_test(
        "security::output::metadata::tests::denial_child",
        "PQKEEP_DISCLOSURE_DENIAL_CHILD",
    );
    assert_eq!(getrlimit(Resource::Memlock), before);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "DE/EN: Nur begrenztes eigenes Kind / bounded own child only"]
fn denial_child() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    assert_eq!(
        std::env::var("PQKEEP_DISCLOSURE_DENIAL_CHILD").unwrap(),
        "1"
    );
    let mut targets: Vec<Sink> = (0..2048).map(|_| Sink::default()).collect();
    let mut retained = Vec::with_capacity(targets.len());
    let mut old = Sink::default();
    let mut existing = DisclosureWriter::new(&mut old).unwrap();
    let baseline = snapshot();
    let mut limit = getrlimit(Resource::Memlock);
    limit.current = Some(0);
    setrlimit(Resource::Memlock, limit).unwrap();
    let mut denied = false;
    for target in &mut targets {
        match DisclosureWriter::new(target) {
            Ok(writer) => retained.push(writer),
            Err(error) => {
                assert_eq!(error, crate::Error::MemoryLock);
                denied = true;
                break;
            }
        }
    }
    assert!(denied);
    existing.write_u64(u64::MAX).unwrap();
    physical(&existing);
    drop(retained);
    assert!(targets.iter().all(|target| target.calls == 0));
    assert_eq!(snapshot(), baseline);
}
