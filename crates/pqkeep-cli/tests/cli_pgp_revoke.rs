//! `pgp revoke` (#650). Contents and effect of the revocation: `pqkeep-openpgp/src/pgp_revoke_tests.rs`,
//! `pqkeep-openpgp/tests/pgp_revocation_certificate.rs`, `scripts/pgp_interop_revocation.py`.
#![allow(clippy::unwrap_used)]

mod common;

use std::path::Path;

const REVOKE: &str = "revoke -k key.json --passphrase-stdin -o";

fn pgp(dir: &Path, args: &str, input: &str) -> (i32, String, String) {
    let args: Vec<&str> = ["pgp"].into_iter().chain(args.split(' ')).collect();
    common::pqkeep(&args, input, dir)
}

fn fingerprint(text: &str) -> Option<String> {
    text.lines()
        .find_map(|line| line.strip_prefix("OpenPGP fingerprint: "))
        .map(str::to_owned)
}

/// Directory with `key.json`, its passphrase as an input line and its fingerprint.
fn new_key() -> (tempfile::TempDir, String, String) {
    let dir = tempfile::tempdir().unwrap();
    let pass = common::random_passphrase();
    let once = format!("{}\n", pass.as_ref().expose_str());
    let keygen = "keygen -n Test --passphrase-stdin -o key.json";
    let (code, created, _) = pgp(dir.path(), keygen, &once.repeat(2));
    assert_eq!(code, 0);
    let fingerprint = fingerprint(&created).unwrap();
    (dir, once, fingerprint)
}

#[test]
fn revoke_requires_a_valid_reason() {
    let (dir, once, _) = new_key();
    for reason in [
        "",
        " --reason",
        " --reason=",
        " --reason none",
        " --reason Compromised",
        " --reason 2",
    ] {
        let (code, _, err) = pgp(dir.path(), &format!("{REVOKE} no.asc{reason}"), &once);
        assert_eq!(code, 2, "{reason}: {err}");
        assert!(err.contains("--reason"), "{reason}: {err}");
        assert!(!dir.path().join("no.asc").exists(), "{reason}");
    }
}

#[test]
fn the_result_is_refused_as_revoked_and_never_overwritten() {
    let (dir, once, expected) = new_key();
    let run = |args: &str, input: &str| pgp(dir.path(), args, input);
    std::fs::write(dir.path().join("data"), b"text").unwrap();
    let (code, _, err) = run(
        "sign data -k key.json --passphrase-stdin -o data.sig",
        &once,
    );
    assert_eq!(code, 0, "{err}");
    for args in [
        "export -k key.json --passphrase-stdin -o cert.asc",
        "encrypt data -r cert.asc --sign-with key.json --passphrase-stdin -o sealed.pgp",
    ] {
        let (code, _, err) = run(args, &once);
        assert_eq!(code, 0, "{args}: {err}");
    }
    let decrypt = "decrypt sealed.pgp -k key.json --passphrase-stdin --verify-with";
    let (code, _, err) = run(&format!("{decrypt} cert.asc -o control"), &once);
    assert_eq!(code, 0, "control: {err}");
    for reason in ["compromised", "superseded", "retired"] {
        let (code, out, err) = run(&format!("{REVOKE} {reason}.asc --reason {reason}"), &once);
        assert_eq!(code, 0, "{reason}: {err}");
        assert_eq!(fingerprint(&out).as_ref(), Some(&expected), "{reason}");
        assert!(err.contains("cannot be undone"), "{reason}: {err}");
        assert!(
            err.contains("no effect until others have it"),
            "{reason}: {err}"
        );

        let (code, _, err) = run(&format!("encrypt data -r {reason}.asc -o data.pgp"), "");
        assert_eq!(code, 1, "{reason}: {err}");
        assert!(err.contains("certificate is revoked"), "{reason}: {err}");
        assert!(!dir.path().join("data.pgp").exists(), "{reason}");
        let (code, _, err) = run(&format!("verify data -s data.sig -c {reason}.asc"), "");
        assert_eq!(code, 7, "{reason}: {err}");
        assert!(err.contains("key is revoked"), "{reason}: {err}");
        let (code, _, err) = run(&format!("{decrypt} {reason}.asc -o plain"), &once);
        assert_eq!(code, 7, "{reason}: {err}");
        assert!(err.contains("key is revoked"), "{reason}: {err}");
        assert!(!dir.path().join("plain").exists(), "{reason}");
    }

    let target = dir.path().join("retired.asc");
    let before = std::fs::read(&target).unwrap();
    let (code, out, err) = run(&format!("{REVOKE} retired.asc --reason compromised"), &once);
    assert_eq!(code, 5, "{err}");
    assert_eq!(
        (fingerprint(&out), std::fs::read(&target).unwrap()),
        (None, before)
    );
}

#[test]
fn add_revocation_writes_a_revoked_certificate_and_needs_no_passphrase() {
    let (dir, once, expected) = new_key();
    let (other, other_once, _) = new_key();
    let run = |args: &str, input: &str| pgp(dir.path(), args, input);
    std::fs::write(dir.path().join("data"), b"text").unwrap();
    for args in [
        "export -k key.json --passphrase-stdin -o cert.asc".to_owned(),
        "sign data -k key.json --passphrase-stdin -o data.sig".to_owned(),
        format!("{REVOKE} good.asc --reason retired"),
    ] {
        let (code, _, err) = run(&args, &once);
        assert_eq!(code, 0, "{args}: {err}");
    }
    let foreign = format!("{REVOKE} other.asc --reason retired");
    assert_eq!(pgp(other.path(), &foreign, &other_once).0, 0);
    let name = "other.asc";
    std::fs::copy(other.path().join(name), dir.path().join(name)).unwrap();

    let add = "add-revocation -c cert.asc -o revoked.asc --revocation";
    for (source, message) in [
        ("other.asc", "belongs to a different key"),
        ("cert.asc", "contains no revocation"),
    ] {
        let (code, out, err) = run(&format!("{add} {source}"), "");
        assert_eq!(code, 1, "{source}: {err}");
        assert!(err.contains(message), "{source}: {err}");
        assert_eq!(fingerprint(&out), None, "{source}");
        assert!(!dir.path().join("revoked.asc").exists(), "{source}");
    }
    let (code, out, err) = run(&format!("{add} good.asc"), "");
    assert_eq!(code, 0, "{err}");
    assert_eq!(fingerprint(&out), Some(expected));

    let (code, _, err) = run("encrypt data -r revoked.asc -o data.pgp", "");
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("certificate is revoked"), "{err}");
    let (code, _, err) = run("verify data -s data.sig -c revoked.asc --strict", "");
    assert_eq!(code, 7, "{err}");
    assert!(err.contains("key is revoked"), "{err}");

    let target = dir.path().join("revoked.asc");
    let before = std::fs::read(&target).unwrap();
    let (code, _, err) = run(&format!("{add} good.asc"), "");
    assert_eq!(code, 5, "{err}");
    assert_eq!(std::fs::read(&target).unwrap(), before);
}
