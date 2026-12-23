//! Sandbox via the real binary: `keygen` works with the sandbox active (Argon2 threads),
//! `--verbose` shows the status, `--no-sandbox` warns with risks.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

#[test]
fn sandboxed_keygen_creates_keys() {
    let dir = tempfile::tempdir().unwrap();
    let pass = format!("{}\n", common::random_passphrase().as_ref().expose_str());
    for kind in ["age", "pgp"] {
        let file = format!("{kind}.key.json");
        let args = [
            "--lang",
            "en",
            "--verbose",
            kind,
            "keygen",
            "--name",
            "Sandbox Test",
            "--out",
            &file,
            "--passphrase-stdin",
        ];
        let (code, _, err) = common::pqkeep(&args, &pass, dir.path());
        assert_eq!(code, 0, "{kind}: {err}");
        assert!(dir.path().join(&file).is_file(), "{kind}");
        assert!(
            err.contains("Sandbox: landlock=") && err.contains("seccomp=full"),
            "{kind}: {err}"
        );
    }
}

#[test]
fn no_sandbox_warns_with_risks() {
    let dir = tempfile::tempdir().unwrap();
    let (code, out, err) = common::pqkeep(
        &["--lang", "de", "--no-sandbox", "passphrase"],
        "",
        dir.path(),
    );
    assert_eq!(code, 0, "{err}");
    assert_eq!(out.lines().count(), 1);
    assert!(err.contains("WARNUNG: --no-sandbox"), "{err}");
    assert!(
        err.contains("Risiken") && err.contains("ALLE Ihre Dateien"),
        "{err}"
    );
    let (_, _, err) = common::pqkeep(
        &["--lang", "en", "--no-sandbox", "passphrase"],
        "",
        dir.path(),
    );
    assert!(
        err.contains("Risks") && err.contains("ALL of your files"),
        "{err}"
    );
}

#[test]
fn no_sandbox_reports_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let pass = format!("{}\n", common::random_passphrase().as_ref().expose_str());
    let args = [
        "--lang",
        "en",
        "--verbose",
        "--no-sandbox",
        "validate",
        "--passphrase-stdin",
    ];
    let (code, _, err) = common::pqkeep(&args, &pass, dir.path());
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("WARNING: --no-sandbox"), "{err}");
    assert!(
        err.contains("Sandbox: landlock=disabled seccomp=disabled"),
        "{err}"
    );
}

#[test]
fn help_lists_no_sandbox_with_warning() {
    let dir = tempfile::tempdir().unwrap();
    let (_, out, _) = common::pqkeep(&["--lang", "de", "--help"], "", dir.path());
    assert!(
        out.contains("--no-sandbox") && out.contains("NUR zur Fehlersuche"),
        "{out}"
    );
}

#[test]
fn cli_commands_run_sandboxed() {
    let dir = tempfile::tempdir().unwrap();
    let pass = format!("{}\n", common::random_passphrase().as_ref().expose_str());
    let args = [
        "--lang",
        "de",
        "--verbose",
        "validate",
        "--passphrase-stdin",
    ];
    let (code, _, err) = common::pqkeep(&args, &pass, dir.path());
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("Sandbox: landlock=") && err.contains("seccomp=full"),
        "{err}"
    );
    // DE: Fehlende Quelle bleibt „nicht gefunden“ (nicht „Zugriff verweigert“).
    // EN: A missing source stays "not found" (not "permission denied").
    let (code, _, err) = common::pqkeep(&["--lang", "de", "inspect", "fehlt.json"], "", dir.path());
    assert_eq!(code, 1);
    assert!(err.contains("nicht gefunden"), "{err}");
}
