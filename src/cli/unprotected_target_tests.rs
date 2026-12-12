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
    assert!(!files::allow_unprotected_target(false));
}

#[test]
fn confirmation_retries_once_with_scoped_opt_in() {
    let runs = Cell::new(0);
    let result = run_with_prompt(
        false,
        true,
        || {
            runs.set(runs.get() + 1);
            let allowed = files::allow_unprotected_target(false);
            let _ = files::allow_unprotected_target(allowed);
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
    assert!(!files::allow_unprotected_target(false));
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
            let allowed = files::allow_unprotected_target(false);
            let _ = files::allow_unprotected_target(allowed);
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
    assert!(!files::allow_unprotected_target(false));
}

#[test]
fn automatic_retry_excludes_multi_output_and_rekey_commands() {
    let cli = crate::cli::args::build(Lang::En);
    let single = cli
        .clone()
        .try_get_matches_from(["pqkeep", "decrypt", "one.pqkf"])
        .unwrap();
    let many = cli
        .clone()
        .try_get_matches_from(["pqkeep", "decrypt", "one.pqkf", "two.pqkf"])
        .unwrap();
    let rekey = cli
        .try_get_matches_from(["pqkeep", "rekey", "old.key.json", "--out", "new.key.json"])
        .unwrap();
    assert!(retry_safe(&single));
    assert!(!retry_safe(&many));
    assert!(!retry_safe(&rekey));
}
