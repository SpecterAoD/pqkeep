#![allow(clippy::unwrap_used, clippy::expect_used)]

/// Clear message instead of "invalid input".
#[test]
fn readable_by_others_has_a_clear_message() {
    let err = pqkeep_cli::Error::InvalidInput {
        field: "readable_by_others",
    };
    let en = super::Failure::from_error(&err);
    assert!(
        en.message.contains("other accounts could read"),
        "{}",
        en.message
    );
}

#[test]
fn unprotected_target_has_a_distinct_exit_code_and_batch_guidance() {
    let err = pqkeep_cli::Error::InvalidInput {
        field: "readable_by_others",
    };
    let failure = super::Failure::from_error(&err);
    assert_eq!(failure.code, super::code::UNPROTECTED_TARGET);
    assert!(failure.message.contains("--allow-unprotected-target"));
}

#[test]
fn explicit_unprotected_target_flag_is_parsed_for_batch_commands() {
    let matches = super::super::args::build()
        .try_get_matches_from([
            "pqkeep",
            "--batch",
            "--allow-unprotected-target",
            "passphrase",
        ])
        .unwrap();
    assert!(matches.get_flag("allow-unprotected-target"));
}

#[test]
fn permission_warning_names_the_mode_and_the_remedy() {
    let warning = pqkeep_cli::envelope::FileWarning::PermissiveMode { mode: 0o644 };
    let text = super::file_warning(warning);
    assert!(text.contains("644") && text.contains("chmod 600"), "{text}");
}
