//! DE: `OpenPGP`-Dateipfade (#479): die geprüfte Quelle ist die entschlüsselte.
//! EN: `OpenPGP` file paths (#479): the checked source is the one decrypted.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use crate::fault_fixture_tests::{assert_no_temps, plan, rewrite_same_length};
use crate::fault_io_tests::{Action, Point, Scope};

/// DE: `OpenPGP`-Schlüssel im PQKeep-Container, entsperrt (Testpassphrase zur Laufzeit, kleinste KDF-Parameter).
/// EN: `OpenPGP` key in a PQKeep container, unlocked (runtime test passphrase, smallest KDF parameters).
fn pgp_key(dir: &Path) -> (crate::envelope::UnlockedKey, u32) {
    let pass =
        crate::security::generator::generate(&crate::security::generator::Options::default())
            .unwrap();
    let params = crate::crypto::kdf::KdfParams {
        memory_kib: crate::crypto::kdf::MIN_MEMORY_KIB,
        iterations: crate::crypto::kdf::MIN_ITERATIONS,
        parallelism: 1,
    };
    let meta = crate::envelope::Metadata {
        name: "PGP <pgp@example.org>".into(),
        organization: None,
        company: None,
        department: None,
        account_type: None,
    };
    let key = crate::envelope::KeyFile::generate(
        &pass,
        crate::crypto::KeyAlgorithm::PgpHybrid,
        &meta,
        &params,
    )
    .unwrap();
    let path = dir.join("k.json");
    crate::envelope::save(&key, &path, crate::envelope::Overwrite::No).unwrap();
    let (key, _) = crate::envelope::load(&path).unwrap();
    let created = super::created_secs(key.created_utc()).unwrap();
    let pass = crate::security::Passphrase::new(pass.as_ref().expose_str()).unwrap();
    (key.unlock(&pass).unwrap(), created)
}

/// DE: Konkurrierender Prozess: legt `b.pgp` unter den Namen der geprüften Quelle. EN: Moves `b.pgp` over the source.
fn swap_in_other_message(path: &Path) {
    fs::rename(path.parent().unwrap().join("b.pgp"), path).unwrap();
}

/// DE: Wird die Quelle nach der Vorprüfung ausgetauscht, entschlüsselt PQKeep trotzdem die geprüfte Datei
/// (ein Handle, kein zweites Öffnen per Namen). Codex-Befund P2 in PR #498.
/// EN: If the source is swapped after the pre-filter, PQKeep still decrypts the checked file (one handle,
/// no second open by name). Codex finding P2 in PR #498.
#[test]
fn the_pre_filtered_handle_is_the_one_decrypted() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let (key, created) = pgp_key(dir);
    let cert = dir.join("k.asc");
    super::pgp_export(&key, created, "PGP <pgp@example.org>", &cert).unwrap();
    for (name, text) in [
        ("a", &b"checked message"[..]),
        ("b", &b"swapped message"[..]),
    ] {
        fs::write(dir.join(name), text).unwrap();
        super::pgp_encrypt_file(&dir.join(name), &dir.join(format!("{name}.pgp")), &[&cert])
            .unwrap();
    }
    let out = dir.join("out");
    let scope = Scope::new(
        dir,
        plan(
            Point::AfterSourceObserve,
            Action::Run(swap_in_other_message),
        ),
    );
    let result = super::pgp_decrypt_file(&dir.join("a.pgp"), &out, &key, created);
    scope.finish();
    result.unwrap();
    assert!(!dir.join("b.pgp").exists(), "the swap happened");
    assert_eq!(fs::read(&out).unwrap(), b"checked message");
}

/// DE: Empfängerzahl 1–64; 64 Empfänger (rund 80 KiB Kopf) passen in den Vorprüfungs-Präfix.
/// EN: Recipient count 1–64; 64 recipients (about 80 KiB of header) fit the pre-filter prefix.
#[test]
fn recipient_count_is_bounded_and_sixty_four_recipients_decrypt() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let (key, created) = pgp_key(dir);
    let cert = dir.join("k.asc");
    super::pgp_export(&key, created, "PGP <pgp@example.org>", &cert).unwrap();
    let plain = dir.join("plain");
    fs::write(&plain, b"for many recipients").unwrap();
    let refused = Err(crate::Error::InvalidInput {
        field: "recipients",
    });
    assert_eq!(
        super::pgp_encrypt_file(&plain, &dir.join("none"), &[]),
        refused
    );
    let many = vec![cert.as_path(); 65];
    assert_eq!(
        super::pgp_encrypt_file(&plain, &dir.join("65"), &many),
        refused
    );
    let message = dir.join("64.pgp");
    super::pgp_encrypt_file(&plain, &message, &many[..64]).unwrap();
    assert!(
        fs::metadata(&message).unwrap().len() > 64 * 1024,
        "header beyond small prefixes"
    );
    let out = dir.join("out");
    super::pgp_decrypt_file(&message, &out, &key, created).unwrap();
    assert_eq!(fs::read(&out).unwrap(), b"for many recipients");
}

/// DE: Lesefehler: Rahmen-/Authentifizierungsfehler = beschädigt, andere (voller Bereich) = E/A.
/// EN: Read failures: framing/authentication = damaged, others (full region) = I/O.
#[test]
fn read_failures_are_classified() {
    use std::io::{Error, ErrorKind};
    for kind in [
        ErrorKind::Other,
        ErrorKind::InvalidInput,
        ErrorKind::InvalidData,
        ErrorKind::UnexpectedEof,
    ] {
        assert_eq!(
            super::pgp_io::read_failure(&Error::from(kind)),
            crate::crypto::guarded::CRYPTO,
            "{kind:?}"
        );
    }
    for kind in [ErrorKind::OutOfMemory, ErrorKind::PermissionDenied] {
        assert_ne!(
            super::pgp_io::read_failure(&Error::from(kind)),
            crate::crypto::guarded::CRYPTO,
            "{kind:?}"
        );
    }
}

#[test]
fn creation_time_is_taken_from_the_container() {
    assert_eq!(
        super::created_secs("2026-12-21T00:00:00Z").unwrap(),
        1_797_811_200
    );
    assert_eq!(super::created_secs("1970-01-01T00:00:02Z").unwrap(), 2);
}

/// Encrypting and signing abort if the source is rewritten at equal length while it is read (#397).
#[test]
fn encrypt_and_sign_abort_on_a_same_length_source_change() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let (key, created) = pgp_key(dir);
    let cert = dir.join("k.asc");
    super::pgp_export(&key, created, "PGP <pgp@example.org>", &cert).unwrap();
    let (source, target) = (dir.join("source"), dir.join("target"));
    let encrypt = || super::pgp_encrypt_file(&source, &target, &[&cert]);
    let sign = || super::pgp_sign_file(&source, &target, &key, created);
    let operations: [&dyn Fn() -> crate::Result<()>; 2] = [&encrypt, &sign];
    for run in operations {
        fs::write(&source, vec![b'A'; 300_000]).unwrap();
        let scope = Scope::new(
            dir,
            plan(Point::AfterSourceOpen, Action::Run(rewrite_same_length)),
        );
        let result = run();
        scope.finish();
        let changed = crate::Error::InvalidInput {
            field: "source_changed",
        };
        assert_eq!(result, Err(changed));
        assert!(!target.exists());
        assert_no_temps(dir);
        // Positive control: works when unchanged.
        run().unwrap();
        fs::remove_file(&target).unwrap();
    }
}
