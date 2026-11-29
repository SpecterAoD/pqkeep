//! DE: Tatsächliche Berichtsrecords, Überläufe, Wipe, Verweigerung und Unwind prüfen.
//! EN: Check actual report records, overflow, wiping, refusal and unwind.
#![allow(clippy::unwrap_used)]
use super::*;
use crate::{
    files::{ConfidentialText, SkipReason},
    locked_owner_test_support::locked,
};

fn physical(report: &Report) {
    let state = report.0.get();
    locked(state);
    locked(&state.files);
    locked(&state.directories);
    locked(&state.bytes);
    locked(&state.skipped);
    locked(&state.signer);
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

fn populated() -> Report {
    let mut report = Report::with_counts(3, 5, 7).unwrap();
    let mut skipped = SkippedEntries::default();
    skipped
        .push(
            ConfidentialText::from_text("public fixture").unwrap(),
            SkipReason::InvalidName,
        )
        .unwrap();
    report.set_skipped(skipped);
    report.set_signer(SignedBy::from_public_key(b"public key fixture").unwrap());
    report
}

#[test]
fn actual_complete_report_record_stays_locked_through_population_move_and_disclosure() {
    let report = populated();
    physical(&report);
    let moved = Box::new(report);
    physical(&moved);
    assert_eq!(
        (moved.files(), moved.directories(), moved.bytes()),
        (3, 5, 7)
    );
    assert_eq!(moved.skipped().len(), 1);
    assert!(moved.signer().is_some());
    assert_eq!(format!("{moved:?}"), "Report([REDACTED])");
    let expected = populated();
    assert_eq!(*moved, expected);
    locked(moved.signer().unwrap().key_id());
}

#[test]
fn checked_summary_arithmetic_preserves_visible_original_on_overflow() {
    let mut report = Report::with_counts(3, u64::MAX, u64::MAX).unwrap();
    assert!(matches!(
        report.add_file(1),
        Err(Error::InvalidInput { field: "archive" })
    ));
    assert!(report.add_directory().is_err());
    assert!(report.add_bytes(1).is_err());
    assert_eq!(
        (report.files(), report.directories(), report.bytes()),
        (3, u64::MAX, u64::MAX)
    );
    physical(&report);
    let mut report = Report::with_counts(u64::MAX, 0, 0).unwrap();
    assert!(report.add_file(0).is_err());
    assert_eq!(report.files(), u64::MAX);
}

#[test]
fn complete_record_zeroization_clears_counts_scratch_and_nested_presence_while_locked() {
    let mut report = populated();
    report.0.get_mut().next_files = 11;
    report.0.get_mut().next_bytes = 13;
    report.0.get_mut().zeroize();
    physical(&report);
    assert_eq!(
        (report.files(), report.directories(), report.bytes()),
        (0, 0, 0)
    );
    assert!(report.skipped().is_empty() && report.signer().is_none());
    assert_eq!(report.0.get().next_files, 0);
    assert_eq!(report.0.get().next_bytes, 0);
}

#[test]
fn actual_report_unwind_and_cleanup_are_verified_in_a_bounded_own_child() {
    crate::locked_owner_test_support::isolated_test(
        "files::report::tests::report_cleanup_child",
        "PQKEEP_REPORT_CLEANUP_CHILD",
    );
}

#[test]
#[ignore = "DE/EN: Nur eigenes begrenztes Kind / bounded own child only"]
fn report_cleanup_child() {
    assert_eq!(std::env::var("PQKEEP_REPORT_CLEANUP_CHILD").unwrap(), "1");
    drop(populated());
    let baseline = snapshot();
    let result = std::panic::catch_unwind(|| {
        let report = populated();
        physical(&report);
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
fn actual_report_factory_refuses_real_kernel_lock_denial_without_changing_parent() {
    use rustix::process::{Resource, getrlimit};
    let before = getrlimit(Resource::Memlock);
    crate::locked_owner_test_support::isolated_test(
        "files::report::tests::report_denial_child",
        "PQKEEP_REPORT_DENIAL_CHILD",
    );
    assert_eq!(getrlimit(Resource::Memlock), before);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "DE/EN: Nur eigenes begrenztes Kind / bounded own child only"]
fn report_denial_child() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    assert_eq!(std::env::var("PQKEEP_REPORT_DENIAL_CHILD").unwrap(), "1");
    let original = populated();
    let passphrase =
        crate::security::generator::generate(&crate::security::generator::Options::default())
            .unwrap();
    let params = crate::crypto::kdf::KdfProfile::Standard.params();
    let mut retained = Vec::with_capacity(2048);
    let baseline = snapshot();
    let mut limit = getrlimit(Resource::Memlock);
    limit.current = Some(0);
    setrlimit(Resource::Memlock, limit).unwrap();
    let mut denied = false;
    for _ in 0..2048 {
        match Report::empty() {
            Ok(report) => retained.push(report),
            Err(error) => {
                assert_eq!(error, Error::MemoryLock);
                denied = true;
                break;
            }
        }
    }
    assert!(denied);
    stream_cannot_read_or_write_under_denial(&passphrase, params);
    physical(&original);
    assert_eq!(
        (original.files(), original.directories(), original.bytes()),
        (3, 5, 7)
    );
    assert!(original.signer().is_some());
    assert_eq!(original.skipped().len(), 1);
    drop(retained);
    assert_eq!(snapshot(), baseline);
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct Untouched(usize);
#[cfg(target_os = "linux")]
impl std::io::Read for Untouched {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        self.0 += 1;
        Err(std::io::ErrorKind::BrokenPipe.into())
    }
}
#[cfg(target_os = "linux")]
impl std::io::Write for Untouched {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        self.0 += 1;
        Err(std::io::ErrorKind::BrokenPipe.into())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0 += 1;
        Err(std::io::ErrorKind::BrokenPipe.into())
    }
}

#[cfg(target_os = "linux")]
fn stream_cannot_read_or_write_under_denial(
    passphrase: &crate::security::StrongPassphrase,
    params: crate::crypto::kdf::KdfParams,
) {
    let mut source = Untouched::default();
    let mut target = Untouched::default();
    let protection = crate::files::Protection::Passphrase { passphrase, params };
    let result = crate::files::encrypt_stream(
        &mut source,
        &mut target,
        &protection,
        None,
        crate::files::EncryptOptions::default(),
    );
    assert_eq!(result, Err(Error::MemoryLock));
    assert_eq!((source.0, target.0), (0, 0));
}
