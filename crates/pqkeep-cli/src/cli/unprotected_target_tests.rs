//! DE: Rückfrage nur beim Schutzfehler; keine dauerhafte Freigabe.
//! EN: Prompt only for protection failure; no lasting opt-in.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::cli::io::Failure;
use std::cell::Cell;

#[test]
fn refusal_does_not_retry_or_prompt_in_batch_mode() {
    let runs = Cell::new(0);
    let prompted = Cell::new(false);
    let result = run_with_prompt(
        false,
        false,
        || {
            runs.set(runs.get() + 1);
            Err(Failure::new(code::UNPROTECTED_TARGET, "refused"))
        },
        || {
            prompted.set(true);
            true
        },
    );
    assert!(result.is_err());
    assert_eq!(runs.get(), 1);
    assert!(!prompted.get());
    assert!(!pqkeep::io::allow_unprotected_target(false));
}

#[test]
fn confirmation_retries_once_with_scoped_opt_in() {
    let runs = Cell::new(0);
    let result = run_with_prompt(
        false,
        true,
        || {
            runs.set(runs.get() + 1);
            let allowed = pqkeep::io::allow_unprotected_target(false);
            let _ = pqkeep::io::allow_unprotected_target(allowed);
            if allowed {
                Ok(())
            } else {
                Err(Failure::new(code::UNPROTECTED_TARGET, "refused"))
            }
        },
        || true,
    );
    assert!(result.is_ok());
    assert_eq!(runs.get(), 2);
    assert!(!pqkeep::io::allow_unprotected_target(false));
}

#[test]
fn unrelated_error_never_prompts() {
    let prompted = Cell::new(false);
    let result = run_with_prompt(
        false,
        true,
        || Err(Failure::new(code::ERROR, "unrelated")),
        || {
            prompted.set(true);
            true
        },
    );
    assert!(result.is_err());
    assert!(!prompted.get());
}

#[test]
fn explicit_flag_runs_once_with_scoped_opt_in() {
    let runs = Cell::new(0);
    let prompted = Cell::new(false);
    let result = run_with_prompt(
        true,
        true,
        || {
            runs.set(runs.get() + 1);
            let allowed = pqkeep::io::allow_unprotected_target(false);
            let _ = pqkeep::io::allow_unprotected_target(allowed);
            assert!(allowed);
            Ok(())
        },
        || {
            prompted.set(true);
            true
        },
    );
    assert!(result.is_ok());
    assert_eq!(runs.get(), 1);
    assert!(!prompted.get());
    assert!(!pqkeep::io::allow_unprotected_target(false));
}

fn matches(args: &[&str]) -> ArgMatches {
    crate::cli::args::build(Lang::En)
        .try_get_matches_from(args)
        .unwrap()
}

#[test]
fn automatic_retry_covers_only_single_secret_outputs() {
    for family in ["age", "pgp"] {
        let decrypt = ["pqkeep", family, "decrypt", "in", "-k", "key", "-o", "out"];
        assert!(retry_safe(&matches(&decrypt)), "{family}");
        let encrypt = [
            "pqkeep",
            family,
            "encrypt",
            "in",
            "--recipient",
            "x",
            "-o",
            "out",
        ];
        assert!(!retry_safe(&matches(&encrypt)), "{family}");
    }
    let rekey = ["pqkeep", "rekey", "old.key.json", "--out", "new.key.json"];
    assert!(!retry_safe(&matches(&rekey)));
}

#[test]
fn preflight_consent_runs_expensive_action_only_once() {
    let runs = Cell::new(0);
    let prompts = Cell::new(0);
    let result = run_with_preflight(
        false,
        true,
        || Some(Err(Failure::new(code::UNPROTECTED_TARGET, "probe"))),
        || {
            runs.set(runs.get() + 1);
            if pqkeep::io::allow_unprotected_target(false) {
                let _ = pqkeep::io::allow_unprotected_target(true);
                Ok(())
            } else {
                Err(Failure::new(code::UNPROTECTED_TARGET, "action"))
            }
        },
        || {
            prompts.set(prompts.get() + 1);
            true
        },
    );
    assert!(result.is_ok());
    assert_eq!(runs.get(), 1);
    assert_eq!(prompts.get(), 1);
    assert!(!pqkeep::io::allow_unprotected_target(false));
}

#[test]
fn preflight_refusal_never_runs_action() {
    let runs = Cell::new(0);
    let result = run_with_preflight(
        false,
        true,
        || Some(Err(Failure::new(code::UNPROTECTED_TARGET, "probe"))),
        || {
            runs.set(runs.get() + 1);
            Ok(())
        },
        || false,
    );
    assert_eq!(result.err().map(|e| e.code), Some(code::UNPROTECTED_TARGET));
    assert_eq!(runs.get(), 0);
    assert!(!pqkeep::io::allow_unprotected_target(false));
}

#[test]
fn protected_preflight_runs_once_without_prompt() {
    let runs = Cell::new(0);
    let prompted = Cell::new(false);
    let result = run_with_preflight(
        false,
        true,
        || Some(Ok(())),
        || {
            runs.set(runs.get() + 1);
            Ok(())
        },
        || {
            prompted.set(true);
            true
        },
    );
    assert!(result.is_ok());
    assert_eq!(runs.get(), 1);
    assert!(!prompted.get());
}

#[test]
fn protection_change_after_preflight_fails_without_retry() {
    let runs = Cell::new(0);
    let prompted = Cell::new(false);
    let result = run_with_preflight(
        false,
        true,
        || Some(Ok(())),
        || {
            runs.set(runs.get() + 1);
            Err(Failure::new(code::UNPROTECTED_TARGET, "changed"))
        },
        || {
            prompted.set(true);
            true
        },
    );
    assert_eq!(result.err().map(|e| e.code), Some(code::UNPROTECTED_TARGET));
    assert_eq!(runs.get(), 1);
    assert!(!prompted.get());
}

#[test]
fn batch_mode_skips_preflight_and_prompt() {
    let probes = Cell::new(0);
    let runs = Cell::new(0);
    let prompted = Cell::new(false);
    let result = run_with_preflight(
        false,
        false,
        || {
            probes.set(probes.get() + 1);
            Some(Err(Failure::new(code::UNPROTECTED_TARGET, "probe")))
        },
        || {
            runs.set(runs.get() + 1);
            Err(Failure::new(code::UNPROTECTED_TARGET, "action"))
        },
        || {
            prompted.set(true);
            true
        },
    );
    assert_eq!(result.err().map(|e| e.code), Some(code::UNPROTECTED_TARGET));
    assert_eq!(probes.get(), 0);
    assert_eq!(runs.get(), 1);
    assert!(!prompted.get());
}

#[test]
fn preflight_leaves_no_files() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("out");
    let out = target.to_str().unwrap();
    for args in [
        &["pqkeep", "age", "keygen", "-n", "synthetic", "-o", out][..],
        &["pqkeep", "pgp", "keygen", "-n", "synthetic", "-o", out],
        &["pqkeep", "age", "decrypt", "in", "-k", "key", "-o", out],
        &["pqkeep", "pgp", "decrypt", "in", "-k", "key", "-o", out],
    ] {
        assert!(matches!(preflight(&matches(args), Lang::En), Some(Ok(()))));
        assert!(!target.exists());
    }
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}
