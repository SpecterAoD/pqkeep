//! DE: Fallible Text-/JSON-Ausgabe ohne globale Hooks. EN: Fallible output without global hooks.

#![allow(clippy::unwrap_used)]

use super::*;
use serde_json::json;

struct FailedWriter {
    flush: bool,
}

impl Write for FailedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.flush {
            Ok(buf.len())
        } else {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::ErrorKind::PermissionDenied.into())
    }
}

#[test]
fn text_and_json_propagate_write_and_flush_errors() {
    let listing = Listing::from_parts(
        files::ConfidentialEntries::default(),
        files::Report::empty().unwrap(),
    )
    .unwrap();
    for flush in [false, true] {
        let mut writer = FailedWriter { flush };
        assert!(write_text(&mut writer, &listing, Lang::En).is_err());
        assert!(write_json(&mut writer, &json!({"ok":true})).is_err());
        assert!(super::super::list_json::write(&mut writer, &listing, "fixture").is_err());
    }
}

/// DE: Neue Borrowed-Ausgabe erhält Schema und JSON-Escaping ohne Value-Pfadkopie.
/// EN: Borrowed output preserves the schema and escaping without a Value path copy.
#[test]
fn borrowed_list_output_preserves_the_existing_envelope() {
    let listing = Listing::from_parts(
        vec![files::ListEntry {
            path: files::ConfidentialText::from_text("ä/b\u{202e}").unwrap(),
            kind: EntryKind::File,
            bytes: Some(17),
        }]
        .try_into()
        .unwrap(),
        files::Report::with_counts(1, 0, 17).unwrap(),
    )
    .unwrap();
    let mut out = Vec::new();
    super::super::list_json::write(&mut out, &listing, "source.pqkf").unwrap();
    assert_eq!(out.last(), Some(&b'\n'));
    assert_eq!(std::str::from_utf8(&out).unwrap().lines().count(), 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&out).unwrap(),
        json!({
            "authentication":"container_integrity", "command":"list", "exit_code":0,
            "ok":true, "schema":SCHEMA, "source":"source.pqkf",
            "entries":[{"bytes":17,"kind":"file","path":"ä/b\u{202e}"}],
            "summary":{"bytes":17,"directories":0,"files":1}
        })
    );
    assert_eq!(format!("{listing:?}"), "Listing([REDACTED])");
}

#[test]
fn text_quotes_names_and_json_is_one_line() {
    let listing = Listing::from_parts(
        vec![files::ListEntry {
            path: files::ConfidentialText::from_text("a\u{202e}b").unwrap(),
            kind: EntryKind::File,
            bytes: Some(0),
        }]
        .try_into()
        .unwrap(),
        files::Report::empty().unwrap(),
    )
    .unwrap();
    let mut out = Vec::new();
    write_text(&mut out, &listing, Lang::En).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains('\u{202e}'));
    let mut out = Vec::new();
    write_json(&mut out, &json!({"path":"ä/b"})).unwrap();
    assert_eq!(std::str::from_utf8(&out).unwrap().lines().count(), 1);
    assert_eq!(
        serde_json::from_slice::<Value>(&out).unwrap()["path"],
        "ä/b"
    );
}

#[test]
fn locked_listing_json_matches_exact_schema_bytes_for_null_maxima_and_controls() {
    let path = "line\0\n\t\"\\\u{202e}😀";
    let source = "public\nsource";
    let listing = maximum_listing(path);
    let value = json!({
        "authentication":"container_integrity", "command":"list", "exit_code":0,
        "ok":true, "schema":SCHEMA, "source":source,
        "entries":[{"bytes":null,"kind":"directory","path":"directory"},
                   {"bytes":u64::MAX,"kind":"file","path":path}],
        "summary":{"bytes":u64::MAX,"directories":u64::MAX,"files":u64::MAX}
    });
    let mut expected = serde_json::to_vec(&value).unwrap();
    expected.push(b'\n');
    let mut actual = Vec::new();
    super::super::list_json::write(&mut actual, &listing, source).unwrap();
    assert_eq!(actual, expected);
}

#[cfg(target_os = "linux")]
#[test]
fn actual_listing_output_lock_denial_runs_bounded_and_preserves_parent_limit() {
    use rustix::process::{Resource, getrlimit};
    let before = getrlimit(Resource::Memlock);
    for format in ["json", "text"] {
        denial_process(format);
    }
    assert_eq!(getrlimit(Resource::Memlock), before);
}

#[cfg(target_os = "linux")]
fn denial_process(format: &str) {
    use std::{
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "cli::list_cmd::tests::locked_list_denial_child",
            "--ignored",
            "--test-threads=1",
        ])
        .env("PQKEEP_LOCKED_LIST_DENIAL_CHILD", "1")
        .env("PQKEEP_LOCKED_LIST_DENIAL_FORMAT", format)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success());
            let output = child.wait_with_output().unwrap();
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
            break;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            assert!(
                Instant::now() < deadline,
                "own listing denial child timed out"
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct Untouched(usize);
#[cfg(target_os = "linux")]
impl Write for Untouched {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += 1;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0 += 1;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "DE/EN: Nur begrenztes eigenes Kind / bounded own child only"]
fn locked_list_denial_child() {
    use rustix::process::{Resource, getrlimit, setrlimit};
    assert_eq!(
        std::env::var("PQKEEP_LOCKED_LIST_DENIAL_CHILD").unwrap(),
        "1"
    );
    let format = std::env::var("PQKEEP_LOCKED_LIST_DENIAL_FORMAT").unwrap();
    assert!(matches!(format.as_str(), "json" | "text"));
    let listing = Listing::from_parts(
        files::ConfidentialEntries::default(),
        files::Report::with_counts(3, 5, 7).unwrap(),
    )
    .unwrap();
    let mut retained = Vec::with_capacity(4096);
    let mut output = Untouched::default();
    drop(listing.entries().try_iter().unwrap());
    let baseline = pqkeep::hardening::memlock::stats().locked_pages;
    let mut limit = getrlimit(Resource::Memlock);
    limit.current = Some(0);
    setrlimit(Resource::Memlock, limit).unwrap();
    let mut denied = false;
    for _ in 0..4096 {
        match listing.entries().try_iter() {
            Ok(iter) => retained.push(iter),
            Err(error) => {
                assert_eq!(error, pqkeep::Error::MemoryLock);
                denied = true;
                break;
            }
        }
    }
    assert!(denied);
    let result = if format == "json" {
        super::super::list_json::write(&mut output, &listing, "public fixture")
    } else {
        write_text(&mut output, &listing, Lang::En)
    };
    assert!(result.is_err());
    assert_eq!(output.0, 0);
    assert_eq!(listing.report().bytes(), 7);
    drop(retained);
    assert_eq!(pqkeep::hardening::memlock::stats().locked_pages, baseline);
}

// DE: Nur öffentliche Referenzdaten. EN: Public oracle fixtures only.
fn maximum_listing(path: &str) -> Listing {
    Listing::from_parts(
        vec![
            files::ListEntry {
                path: files::ConfidentialText::from_text("directory").unwrap(),
                kind: EntryKind::Directory,
                bytes: None,
            },
            files::ListEntry {
                path: files::ConfidentialText::from_text(path).unwrap(),
                kind: EntryKind::File,
                bytes: Some(u64::MAX),
            },
        ]
        .try_into()
        .unwrap(),
        files::Report::with_counts(u64::MAX, u64::MAX, u64::MAX).unwrap(),
    )
    .unwrap()
}

#[test]
fn locked_listing_text_matches_exact_std_debug_bytes_in_both_languages() {
    let path = "line\0\n\t\"\\\u{202e}😀";
    let listing = maximum_listing(path);
    for lang in [Lang::De, Lang::En] {
        let s = texts(lang);
        let expected = format!(
            "{}\n{}\t-\t{:?}\n{}\t{}\t{:?}\n{}: {} / {} / {}\n",
            s.verified,
            s.directory,
            "directory",
            s.file,
            u64::MAX,
            path,
            super::super::text::texts(lang).msg_summary,
            u64::MAX,
            u64::MAX,
            u64::MAX
        );
        let mut actual = Vec::new();
        write_text(&mut actual, &listing, lang).unwrap();
        assert_eq!(actual, expected.as_bytes());
    }
}
