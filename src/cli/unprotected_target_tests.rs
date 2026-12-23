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
fn v2_directory_header_selects_preflight_without_unlocking() {
    use pqkeep::crypto::kdf::KdfProfile;
    use pqkeep::files::format_v2::{HeaderV2, Slot};

    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("archive.pqkf");
    let target = root.path().join("output");
    let mut salt = [0u8; 32];
    let mut nonce = [0u8; 12];
    let mut prefix = [0u8; 7];
    let mut wrap = [0u8; pqkeep::crypto::wrap::WRAPPED_LEN];
    getrandom::fill(&mut salt).unwrap();
    getrandom::fill(&mut nonce).unwrap();
    getrandom::fill(&mut prefix).unwrap();
    getrandom::fill(&mut wrap).unwrap();
    let header = HeaderV2 {
        content: files::Content::Directory,
        prefix,
        slots: vec![Slot::Passphrase {
            factor: false,
            params: KdfProfile::Standard.params(),
            salt: salt.to_vec(),
            nonce,
        }],
        wraps: vec![wrap],
        signer: None,
        v4: None,
    };
    std::fs::write(&source, header.encode().unwrap()).unwrap();
    let args = crate::cli::args::build(Lang::En)
        .try_get_matches_from([
            "pqkeep",
            "decrypt",
            source.to_str().unwrap(),
            "--out",
            target.to_str().unwrap(),
        ])
        .unwrap();
    assert_eq!(content(&source), Some(files::Content::Directory));
    assert!(matches!(preflight(&args, Lang::En), Some(Ok(()))));
    assert!(!target.exists());
}

#[test]
fn generate_and_factor_preflight_leave_no_files() {
    let root = tempfile::tempdir().unwrap();
    for (command, extra) in [
        ("generate", &["--name", "synthetic"][..]),
        ("factor", &[][..]),
    ] {
        let target = root.path().join(format!("{command}.bin"));
        let mut args = vec!["pqkeep", command, "--out", target.to_str().unwrap()];
        args.extend_from_slice(extra);
        let matches = crate::cli::args::build(Lang::En)
            .try_get_matches_from(args)
            .unwrap();
        assert!(matches!(preflight(&matches, Lang::En), Some(Ok(()))));
        assert!(!target.exists());
    }
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}
