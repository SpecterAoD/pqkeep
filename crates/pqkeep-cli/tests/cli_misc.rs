//! CLI: validate, passphrase, help per command with example
//! and exit codes, no passphrase possible via argument.

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use pqkeep::passphrase::Passphrase;
use pqkeep::security::StrongPassphrase;

const COMMANDS: [&str; 6] = ["age", "pgp", "rekey", "validate", "passphrase", "inspect"];

fn tmp() -> std::path::PathBuf {
    std::env::temp_dir()
}

#[test]
fn passphrase_command_outputs_only_the_passphrase() {
    let (code, out, err) = common::pqkeep(&["passphrase", "--length", "32"], "", &tmp());
    assert_eq!(code, 0);
    let line = out.trim_end_matches('\n');
    assert_eq!(out.lines().count(), 1);
    assert_eq!(line.chars().count(), 32);
    assert!(StrongPassphrase::try_from(Passphrase::new(line).unwrap()).is_ok());
    assert!(err.contains("Estimated strength"));
    let (code, out, _) = common::pqkeep(&["passphrase", "--no-ambiguous"], "", &tmp());
    assert_eq!(code, 0);
    assert!(!out.trim_end().chars().any(|c| "0O1lI|`'\"".contains(c)));
    let (code, _, _) = common::pqkeep(&["passphrase", "--length", "8"], "", &tmp());
    assert_eq!(code, 1);
}

#[test]
fn validate_reports_reasons_and_exit_codes() {
    let (code, _, err) = common::pqkeep(&["validate", "--passphrase-stdin"], "aaaa\n", &tmp());
    assert_eq!(code, 4);
    for reason in ["too short", "no uppercase letter", "repetitions"] {
        assert!(err.contains(reason), "{reason}: {err}");
    }
    let strong = common::random_passphrase().as_ref().expose_str().to_owned();
    let (code, out, _) = common::pqkeep(
        &["validate", "--passphrase-stdin"],
        &format!("{strong}\r\n"),
        &tmp(),
    );
    assert_eq!(code, 0, "CRLF is stripped");
    assert!(out.contains("meets all rules"));
}

#[test]
fn no_tty_without_stdin_flag_is_usage_error() {
    let (code, _, err) = common::pqkeep(&["validate"], "", &tmp());
    assert_eq!(code, 2);
    assert!(err.contains("--passphrase-stdin"));
}

#[test]
fn passphrase_cannot_be_given_as_argument() {
    for attempt in [
        ["validate", "--passphrase", "x"],
        ["validate", "--password", "x"],
    ] {
        let (code, _, _) = common::pqkeep(&attempt, "", &tmp());
        assert_eq!(code, 2, "{attempt:?}");
    }
}

#[test]
fn help_per_command() {
    let (code, out, _) = common::pqkeep(&["--help"], "", &tmp());
    assert_eq!(code, 0);
    assert!(out.contains("Example") && out.contains("Exit codes"));
    for cmd in COMMANDS {
        let (code, out, _) = common::pqkeep(&[cmd, "--help"], "", &tmp());
        assert_eq!(code, 0, "{cmd}");
        for needle in ["Example", "Exit codes", "pqkeep"] {
            assert!(out.contains(needle), "{cmd}: {needle}");
        }
    }
    let (_, out, _) = common::pqkeep(&["age", "keygen", "--help"], "", &tmp());
    assert!(out.contains("Create an age identity"));
}

#[test]
fn help_contains_no_example_secrets() {
    common::assert_no_secret_like_words(&common::pqkeep(&["--help"], "", &tmp()).1);
    for cmd in COMMANDS {
        let (_, out, _) = common::pqkeep(&[cmd, "--help"], "", &tmp());
        common::assert_no_secret_like_words(&out);
    }
}
