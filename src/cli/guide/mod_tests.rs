#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::signing::sign_args;
use super::{child_args, command_line, consent_of, quote, wanted};
use crate::cli::args::build;
use pqkeep::security::Lang;

#[test]
fn quoting_for_display() {
    assert_eq!(quote("ml-kem-1024"), "ml-kem-1024");
    assert_eq!(quote("Anna Muster"), "'Anna Muster'");
    assert_eq!(quote("O'Neil"), r"'O'\''Neil'");
    assert_eq!(quote(""), "''");
    let args = ["generate".to_owned(), "--name".to_owned(), "A B".to_owned()];
    assert_eq!(command_line(&args), "pqkeep generate --name 'A B'");
}

/// DE: U01: Geführtes Signieren gibt die Faktordatei nur weiter, wenn eine gewählt wurde.
/// EN: U01: guided signing passes the factor file on only if one was chosen.
#[test]
fn u01_sign_arguments_with_and_without_factor_file() {
    assert_eq!(
        sign_args("k.key.json", None, "a.sig", "a.pdf"),
        [
            "sign",
            "--key",
            "k.key.json",
            "--out",
            "a.sig",
            "--",
            "a.pdf"
        ]
    );
    assert_eq!(
        sign_args("k.key.json", Some("/usb/k.factor"), "a.sig", "-a.pdf"),
        [
            "sign",
            "--key",
            "k.key.json",
            "--factor-file",
            "/usb/k.factor",
            "--out",
            "a.sig",
            "--",
            "-a.pdf"
        ]
    );
}

#[test]
fn never_wanted_without_a_terminal() {
    // DE: Testprozesse haben kein Terminal. EN: Test processes have no terminal.
    for argv in [
        &["pqkeep", "generate"][..],
        &["pqkeep", "sign"],
        &["pqkeep", "verify"],
    ] {
        let m = build(Lang::En).try_get_matches_from(argv).unwrap();
        let (name, sub) = m.subcommand().unwrap();
        assert!(!wanted(name, sub), "{argv:?}");
    }
}

/// DE: #412: Die ausdrückliche Freigabe erreicht die Kindbefehle des geführten Ablaufs, vor dem Befehl
/// (Codex-Fund zu PR #458); ohne Freigabe wird nichts ergänzt.
/// EN: #412: The explicit opt-in reaches guided-flow child commands, before the command (Codex finding on
/// PR #458); without it nothing is added.
#[test]
fn guided_child_commands_receive_the_explicit_opt_in() {
    let command = ["generate".to_owned(), "--name".to_owned(), "A".to_owned()];
    for (argv, expected) in [
        (
            vec!["pqkeep", "generate", "--allow-unprotected-target"],
            true,
        ),
        (
            vec!["pqkeep", "--allow-unprotected-target", "generate"],
            true,
        ),
        (vec!["pqkeep", "generate"], false),
    ] {
        let matches = build(Lang::En).try_get_matches_from(&argv).unwrap();
        let (_, sub) = matches.subcommand().unwrap();
        let args = child_args(Lang::En, consent_of(sub), &command);
        let flag = args.iter().position(|a| a == "--allow-unprotected-target");
        assert_eq!(flag.is_some(), expected, "{argv:?} -> {args:?}");
        if let Some(at) = flag {
            assert!(at < args.iter().position(|a| a == "generate").unwrap());
        }
    }
}
