//! DE: `OpenPGP`-Dateipfade (#479): die geprüfte Quelle ist die entschlüsselte.
//! EN: `OpenPGP` file paths (#479): the checked source is the one decrypted.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use crate::fault_fixture_tests::plan;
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
