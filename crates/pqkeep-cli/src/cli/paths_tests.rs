//! Every file and target directory named on the command line is checked before the command starts.
#![allow(clippy::unwrap_used)]

use std::path::Path;

use super::check;
use crate::cli::args::build;

fn found(argv: &[&str]) -> bool {
    let argv = std::iter::once(&"pqkeep").chain(argv);
    let m = build().try_get_matches_from(argv).unwrap();
    let (name, sub) = m.subcommand().unwrap();
    check(name, sub).is_ok()
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// `FILE` stands for an input file, `OUT` for a target file.
const COMMANDS: &[&[&str]] = &[
    &["inspect", "FILE"],
    &["rekey", "FILE", "--backup", "OUT", "--out", "OUT"],
    &[
        "age",
        "encrypt",
        "FILE",
        "--recipient",
        "age1example",
        "-o",
        "OUT",
    ],
    &["age", "decrypt", "FILE", "-k", "FILE", "-o", "OUT"],
    &[
        "age",
        "import",
        "--identity",
        "FILE",
        "-n",
        "a",
        "-o",
        "OUT",
    ],
    &[
        "pgp",
        "encrypt",
        "FILE",
        "-r",
        "FILE",
        "-r",
        "FILE",
        "-o",
        "OUT",
        "--sign-with",
        "FILE",
    ],
    &[
        "pgp",
        "decrypt",
        "FILE",
        "-k",
        "FILE",
        "-o",
        "OUT",
        "--verify-with",
        "FILE",
    ],
    &["pgp", "verify", "FILE", "-s", "FILE", "-c", "FILE"],
];

#[test]
fn missing_inputs_and_target_directories_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("a");
    std::fs::write(&file, b"x").unwrap();
    let (missing, target) = (dir.path().join("missing"), dir.path().join("out"));
    let nowhere = missing.join("out");
    let (f, x, o, n) = (text(&file), text(&missing), text(&target), text(&nowhere));
    for command in COMMANDS {
        let good: Vec<&str> = command
            .iter()
            .map(|arg| match *arg {
                "FILE" => f,
                "OUT" => o,
                other => other,
            })
            .collect();
        assert!(found(&good), "control: {command:?}");
        for (i, arg) in command.iter().enumerate() {
            let mut bad = good.clone();
            match *arg {
                "FILE" => bad[i] = x,
                "OUT" => bad[i] = n,
                _ => continue,
            }
            assert!(!found(&bad), "{command:?}, argument {i}");
        }
    }
}
