//! Help: all commands and topics (with example), no example secrets, completions for all shells, man page.

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

const COMMANDS: &[&str] = &[
    "age",
    "pgp",
    "rekey",
    "validate",
    "passphrase",
    "inspect",
    "help",
    "completions",
    "man",
];
/// Subcommands of `age` and `pgp`.
const NESTED: &[(&str, &[&str])] = &[
    (
        "age",
        &["keygen", "import", "recipient", "encrypt", "decrypt"],
    ),
    (
        "pgp",
        &[
            "keygen",
            "export",
            "encrypt",
            "decrypt",
            "sign",
            "verify",
            "revoke",
            "add-revocation",
        ],
    ),
];
const TOPICS: [&str; 6] = [
    "passphrase",
    "algorithms",
    "container",
    "files",
    "security",
    "verify",
];

fn run(args: &[&str]) -> (i32, String, String) {
    common::pqkeep(args, "", &std::env::temp_dir())
}

/// Every command path: top level and nested.
fn paths() -> Vec<Vec<&'static str>> {
    let top = COMMANDS.iter().map(|c| vec![*c]);
    let nested = NESTED
        .iter()
        .flat_map(|(group, subs)| subs.iter().map(|s| vec![*group, *s]));
    top.chain(nested).collect()
}

fn all_help_texts() -> Vec<String> {
    let mut texts = vec![run(&["--help"]).1, run(&["help"]).1];
    for path in paths() {
        let args = [&path[..], &["--help"]].concat();
        texts.push(run(&args).1);
    }
    for topic in TOPICS {
        texts.push(run(&["help", topic]).1);
    }
    texts
}

#[test]
fn every_command_has_help_with_example() {
    let exit = "Exit codes";
    for path in paths() {
        let cmd = path.join(" ");
        for flag in ["--help", "-h"] {
            let (code, out, _) = run(&[&path[..], &[flag]].concat());
            assert_eq!(code, 0, "{cmd} {flag}");
            for needle in ["Example", "Usage:", exit] {
                assert!(out.contains(needle), "{cmd} {flag}: {needle}");
            }
            let codes = out.split_once(exit).unwrap().1;
            for value in 0..=7 {
                assert!(
                    codes.contains(&format!("  {value}  ")),
                    "{cmd} {flag}: exit code {value}"
                );
            }
        }
    }
}

#[test]
fn every_topic_has_an_example() {
    for topic in TOPICS {
        let (code, out, _) = run(&["help", topic]);
        assert_eq!(code, 0, "{topic}");
        assert!(out.contains("Example"), "{topic}");
    }
    assert_eq!(run(&["help", "unknown"]).0, 2);
}

#[test]
fn command_list_matches_root_help() {
    let (code, out, _) = run(&["--help"]);
    assert_eq!(code, 0);
    // Compare names only, independently of descriptions, order and column width.
    let mut lines = out.lines().skip_while(|line| *line != "Commands:");
    assert_eq!(lines.next(), Some("Commands:"));
    let mut actual: Vec<_> = lines
        .take_while(|line| !line.trim().is_empty())
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    let mut expected = COMMANDS.to_vec();
    actual.sort_unstable();
    expected.sort_unstable();
    assert_eq!(actual, expected, "command coverage");
}

#[test]
fn nested_lists_match_the_group_help() {
    for (group, subs) in NESTED {
        let (_, out, _) = run(&[group, "--help"]);
        let mut actual: Vec<_> = out
            .lines()
            .skip_while(|line| *line != "Commands:")
            .skip(1)
            .take_while(|line| !line.trim().is_empty())
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        let mut expected = subs.to_vec();
        actual.sort_unstable();
        expected.sort_unstable();
        assert_eq!(actual, expected, "{group}: command coverage");
    }
}

#[test]
fn container_topic_warns_about_plaintext_metadata() {
    assert!(run(&["help", "container"]).1.contains("NOT encrypted"));
}

#[test]
fn no_example_secrets_anywhere() {
    for text in all_help_texts() {
        common::assert_no_secret_like_words(&text);
    }
}

#[test]
fn completions_and_man_page() {
    for (shell, marker) in [
        ("bash", "complete"),
        ("zsh", "#compdef pqkeep"),
        ("fish", "complete -c pqkeep"),
    ] {
        let (code, out, _) = run(&["completions", shell]);
        assert_eq!(code, 0, "{shell}");
        assert!(out.contains(marker) && out.contains("encrypt"), "{shell}");
    }
    let (code, out, _) = run(&["man"]);
    assert_eq!(code, 0);
    assert!(out.contains(".TH pqkeep 1") && out.contains("encrypt"));
}

#[test]
fn usage_error_has_a_clear_prefix() {
    let (code, _, err) = run(&["unknown"]);
    assert_eq!(code, 2);
    assert!(err.contains("Usage error"), "{err}");
}
