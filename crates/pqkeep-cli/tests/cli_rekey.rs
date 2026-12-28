//! RKEY-004–007/011: CLI, safe input, boundaries and early rejection.
#![allow(clippy::unwrap_used)]
mod common;

use pqkeep_cli::envelope;
use pqkeep_cli::security::StrongPassphrase;
use zeroize::Zeroizing;

type Fixture = common::rekey::Fixture<StrongPassphrase>;

fn input(f: &Fixture) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "{}\n{}\n{}\n",
        f.old.as_ref().expose_str(),
        f.new.as_ref().expose_str(),
        f.new.as_ref().expose_str()
    ))
}

fn run(f: &Fixture, args: &[&str], input: &str) -> (i32, String, String) {
    let result = common::pqkeep(args, input, f.root.path());
    for text in [&result.1, &result.2] {
        for secret in [f.old.as_ref().expose_str(), f.new.as_ref().expose_str()] {
            assert!(!text.contains(secret), "Secret output");
        }
    }
    result
}

#[test]
fn rkey004_005_011_cli_new_output_and_confirmed_replacement() {
    for replace in [false, true] {
        let f = common::rekey_fixture(pqkeep_cli::AGE_HYBRID);
        let before = std::fs::read(&f.source).unwrap();
        let out = if replace { "key.json" } else { "new.json" };
        let mut args = vec![
            "--batch",
            "rekey",
            "key.json",
            "--out",
            out,
            "--passphrase-stdin",
        ];
        if replace {
            args.extend(["--backup", "backup.json", "--force", "--yes"]);
        }
        let (code, text, _) = run(&f, &args, &input(&f));
        assert_eq!(code, 0);
        assert!(text.contains("renewed"));
        f.assert_identity(
            &envelope::load(&f.root.path().join(out), &pqkeep_cli::KEY_ALGORITHMS)
                .unwrap()
                .0,
        );
        let preserved = if replace { &f.backup } else { &f.source };
        assert!(
            std::fs::read(preserved).unwrap() == before,
            "Original changed"
        );
    }
}

#[test]
fn rkey006_011_cli_input_rejects_mismatch_weak_short_and_oversized_frames() {
    let f = common::rekey_fixture(pqkeep_cli::AGE_HYBRID);
    let args = [
        "rekey",
        "key.json",
        "--out",
        "new.json",
        "--passphrase-stdin",
    ];
    let old = f.old.as_ref().expose_str();
    let new = f.new.as_ref().expose_str();
    let weak = &old[..1];
    let cases = [
        (Zeroizing::new(String::new()), 2),
        (Zeroizing::new(format!("{old}\n{new}\n{old}\n")), 2),
        (Zeroizing::new(format!("{old}\n{weak}\n{weak}\n")), 4),
        (Zeroizing::new(format!("{new}\n{new}\n{new}\n")), 3),
        (Zeroizing::new(format!("{old}\n{new}\n{new}\nextra\n")), 2),
        (Zeroizing::new(format!("{}\n", old.repeat(200))), 2),
    ];
    for (data, expected) in cases {
        assert_eq!(run(&f, &args, &data).0, expected);
        assert!(!f.output.exists() && !f.backup.exists());
    }
    assert!(
        envelope::load(&f.source, &pqkeep_cli::KEY_ALGORITHMS)
            .unwrap()
            .0
            .unlock(f.old.as_ref())
            .is_ok()
    );
}

#[test]
fn rkey005_007_cli_refuses_foreign_output_and_unconfirmed_or_unbacked_replace() {
    let f = common::rekey_fixture(pqkeep_cli::AGE_HYBRID);
    std::fs::write(&f.output, b"foreign").unwrap();
    for args in [
        vec!["rekey", "key.json", "-o", "new.json", "--force", "--yes"],
        vec!["rekey", "key.json", "-o", "key.json"],
    ] {
        assert_eq!(run(&f, &args, "").0, 5);
    }
    assert_eq!(
        run(
            &f,
            &["rekey", "key.json", "-o", "key.json", "--force", "--yes"],
            ""
        )
        .0,
        1
    );
    assert_eq!(
        run(
            &f,
            &[
                "--batch",
                "rekey",
                "key.json",
                "-o",
                "key.json",
                "--force",
                "--backup",
                "backup.json"
            ],
            ""
        )
        .0,
        2
    );
    assert!(!f.backup.exists());
    assert!(
        std::fs::read(&f.output).unwrap() == b"foreign",
        "Foreign output changed"
    );
    assert!(
        envelope::load(&f.source, &pqkeep_cli::KEY_ALGORITHMS)
            .unwrap()
            .0
            .unlock(f.old.as_ref())
            .is_ok()
    );
}

#[test]
fn rkey003_011_cli_rejects_global_file_batch_prompt_and_min_bits() {
    let f = common::rekey_fixture(pqkeep_cli::AGE_HYBRID);
    assert_eq!(
        run(
            &f,
            &[
                "--passphrase-file",
                "absent",
                "rekey",
                "absent",
                "-o",
                "new.json"
            ],
            ""
        )
        .0,
        2
    );
    let mut args = vec!["--batch", "rekey", "key.json", "-o", "new.json"];
    assert_eq!(run(&f, &args, "").0, 2);
    args.extend(["--passphrase-stdin", "--min-bits", "256"]);
    assert_eq!(run(&f, &args, &input(&f)).0, 4);
    assert!(!f.output.exists());
}

#[test]
fn an_unknown_format_version_is_refused_and_the_file_stays_unchanged() {
    let f = common::rekey_fixture(pqkeep_cli::AGE_HYBRID);
    let current = std::fs::read_to_string(&f.source).unwrap();
    let other = current.replace("\"format_version\": 1", "\"format_version\": 2");
    assert!(other != current, "Version field not found");
    std::fs::write(&f.source, &other).unwrap();
    let args = [
        "--batch",
        "rekey",
        "key.json",
        "--out",
        "key.json",
        "--passphrase-stdin",
        "--backup",
        "backup.json",
        "--force",
        "--yes",
    ];
    let (code, _, err) = run(&f, &args, &input(&f));
    assert_ne!(code, 0);
    assert!(err.contains("unsupported"), "{err}");
    assert_eq!(std::fs::read_to_string(&f.source).unwrap(), other);
    assert!(!f.backup.exists());
    // Control: the same call replaces the file with the known version.
    std::fs::write(&f.source, &current).unwrap();
    assert_eq!(run(&f, &args, &input(&f)).0, 0);
    assert_ne!(std::fs::read_to_string(&f.source).unwrap(), current);
}
