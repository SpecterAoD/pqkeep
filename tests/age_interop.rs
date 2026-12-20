//! DE: age-Hybridprofil mit Schlüsselcontainer und atomarer Dateiausgabe (#478).
//! EN: age hybrid profile with key container and atomic file output (#478).
#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use age::secrecy::ExposeSecret;
use pqkeep::Error;
use pqkeep::crypto::{KeyAlgorithm, age_key, kdf};
use pqkeep::envelope::{self, KeyFile, Metadata, Overwrite, UnlockedKey};
use pqkeep::security::{Passphrase, generator};
use tempfile::tempdir;

fn params() -> kdf::KdfParams {
    kdf::KdfParams {
        memory_kib: kdf::MIN_MEMORY_KIB,
        iterations: kdf::MIN_ITERATIONS,
        parallelism: 1,
    }
}

fn meta() -> Metadata {
    Metadata {
        name: "age interop".into(),
        organization: None,
        company: None,
        department: None,
        account_type: None,
    }
}

/// DE: Klartext-Identität (wie von age-keygen) importieren und im Container entsperren.
/// EN: Import a plaintext identity (as from age-keygen) and unlock it from the container.
fn imported(dir: &Path, name: &str) -> (UnlockedKey, String) {
    let identity = age::pq::Identity::generate();
    let plain = dir.join(format!("{name}.txt"));
    let text = format!(
        "# created: by test\n{}\n",
        identity.to_string().expose_secret()
    );
    fs::write(&plain, text).unwrap();
    fs::set_permissions(&plain, fs::Permissions::from_mode(0o600)).unwrap();
    let seed = pqkeep::files::age_import_identity(&plain).unwrap();
    let public = age_key::public_from_seed(seed.expose()).unwrap();
    let recipient = age_key::recipient(&public).unwrap();
    assert_eq!(
        recipient,
        identity.to_public().to_string(),
        "import keeps the identity"
    );
    let pass = generator::generate(&generator::Options::default()).unwrap();
    let key = KeyFile::create(
        &pass,
        KeyAlgorithm::AgeHybrid,
        seed.expose(),
        &public,
        &meta(),
        &params(),
    )
    .unwrap();
    let path = dir.join(format!("{name}.key.json"));
    envelope::save(&key, &path, Overwrite::No).unwrap();
    let (loaded, _) = envelope::load(&path).unwrap();
    let unlocked = loaded
        .unlock(&Passphrase::new(pass.as_ref().expose_str()).unwrap())
        .unwrap();
    (unlocked, recipient)
}

#[test]
fn hybrid_roundtrip_with_key_container_and_rejects_bad_inputs() {
    let dir = tempdir().unwrap();
    let (key, recipient) = imported(dir.path(), "own");
    let (other, _) = imported(dir.path(), "other");
    for len in [0, 1, 65_535, 65_536, 65_537, 196_609] {
        roundtrip_case(dir.path(), &key, &other, &recipient, len);
    }
    let encrypted = dir.path().join("encrypted-1");
    let refused = dir.path().join("refused");
    let linked = dir.path().join("linked");
    std::os::unix::fs::symlink(&encrypted, &linked).unwrap();
    assert!(pqkeep::files::age_decrypt_file(&linked, &refused, &key).is_err());
    assert!(!refused.exists());
}

#[test]
fn import_refuses_readable_or_invalid_identity_files() {
    let dir = tempdir().unwrap();
    let identity = age::pq::Identity::generate();
    let open = dir.path().join("open.txt");
    fs::write(&open, identity.to_string().expose_secret()).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(pqkeep::files::age_import_identity(&open).is_err());
    let two = dir.path().join("two.txt");
    let text = format!("{0}\n{0}\n", identity.to_string().expose_secret());
    fs::write(&two, text).unwrap();
    fs::set_permissions(&two, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        pqkeep::files::age_import_identity(&two).err(),
        Some(Error::InvalidInput {
            field: "identity_file"
        })
    );
}

#[test]
fn only_age_key_containers_decrypt_age_files() {
    let dir = tempdir().unwrap();
    let plain = dir.path().join("plain");
    let encrypted = dir.path().join("encrypted");
    let (_, recipient) = imported(dir.path(), "own");
    fs::write(&plain, b"data").unwrap();
    pqkeep::files::age_encrypt_file(&plain, &encrypted, &[&recipient]).unwrap();
    let pass = generator::generate(&generator::Options::default()).unwrap();
    let kem = KeyFile::generate(
        &pass,
        KeyAlgorithm::Kem(pqkeep::crypto::KemAlgorithm::default()),
        &meta(),
        &params(),
    )
    .unwrap()
    .unlock(&Passphrase::new(pass.as_ref().expose_str()).unwrap())
    .unwrap();
    let target = dir.path().join("restored");
    assert_eq!(
        pqkeep::files::age_decrypt_file(&encrypted, &target, &kem),
        Err(Error::InvalidInput { field: "key" })
    );
    assert!(!target.exists());
}

fn roundtrip_case(
    dir: &Path,
    key: &UnlockedKey,
    wrong_key: &UnlockedKey,
    recipient: &str,
    len: usize,
) {
    let plain = dir.join(format!("plain-{len}"));
    let encrypted = dir.join(format!("encrypted-{len}"));
    let restored = dir.join(format!("restored-{len}"));
    let failed = dir.join(format!("failed-{len}"));
    fs::write(&plain, vec![0x5a; len]).unwrap();
    pqkeep::files::age_encrypt_file(&plain, &encrypted, &[recipient]).unwrap();
    pqkeep::files::age_decrypt_file(&encrypted, &restored, key).unwrap();
    assert_eq!(fs::read(&restored).unwrap(), fs::read(&plain).unwrap());
    assert!(pqkeep::files::age_decrypt_file(&encrypted, &restored, key).is_err());
    // DE/EN: Falscher Schlüssel = Exit 3 (Decrypt), kein E/A-Fehler / wrong key is Decrypt.
    assert_eq!(
        pqkeep::files::age_decrypt_file(&encrypted, &failed, wrong_key),
        Err(Error::Decrypt)
    );
    assert!(!failed.exists());
    assert!(pqkeep::files::age_encrypt_file(&plain, &encrypted, &[recipient]).is_err());
    if len > 0 {
        let mut damaged = fs::read(&encrypted).unwrap();
        damaged.pop();
        let damaged_path = dir.join(format!("damaged-{len}"));
        fs::write(&damaged_path, damaged).unwrap();
        assert_eq!(
            pqkeep::files::age_decrypt_file(&damaged_path, &failed, key),
            Err(Error::Decrypt)
        );
        assert!(!failed.exists());
    }
    if len == 65_537 {
        let mut damaged = fs::read(&encrypted).unwrap();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        let damaged_path = dir.join("tag-damaged");
        fs::write(&damaged_path, damaged).unwrap();
        assert_eq!(
            pqkeep::files::age_decrypt_file(&damaged_path, &failed, key),
            Err(Error::Decrypt)
        );
        assert!(!failed.exists());
    }
}

/// DE: Bis zu 64 Empfänger sind erlaubt; unser Schlüssel steht zuletzt (alle Stanzas werden versucht).
/// EN: Up to 64 recipients are allowed; our key comes last (every stanza is tried).
#[test]
fn sixty_four_recipients_round_trip_within_the_locked_heap() {
    let dir = tempdir().unwrap();
    let (key, own) = imported(dir.path(), "own");
    let others: Vec<String> = (0..63)
        .map(|_| age::pq::Identity::generate().to_public().to_string())
        .collect();
    let mut recipients: Vec<&str> = others.iter().map(String::as_str).collect();
    recipients.push(&own);
    let plain = dir.path().join("plain");
    let encrypted = dir.path().join("encrypted");
    let restored = dir.path().join("restored");
    fs::write(&plain, vec![0x42; 70_000]).unwrap();
    pqkeep::files::age_encrypt_file(&plain, &encrypted, &recipients).unwrap();
    pqkeep::files::age_decrypt_file(&encrypted, &restored, &key).unwrap();
    assert_eq!(fs::read(&restored).unwrap(), fs::read(&plain).unwrap());
}

/// DE: Kürzung im Kopf oder in der Nonce ist ein Entschlüsselungsfehler (Exit 3), kein E/A-Fehler.
/// EN: Truncation inside the header or nonce is a decryption failure (exit 3), not an I/O error.
#[test]
fn truncated_header_or_nonce_is_a_decryption_failure() {
    let dir = tempdir().unwrap();
    let (key, recipient) = imported(dir.path(), "own");
    let plain = dir.path().join("plain");
    let encrypted = dir.path().join("encrypted");
    // DE/EN: Zwei volle Chunks plus Rest / two full chunks plus a tail.
    fs::write(&plain, vec![0x33; 2 * 65_536 + 10]).unwrap();
    pqkeep::files::age_encrypt_file(&plain, &encrypted, &[&recipient]).unwrap();
    let data = fs::read(&encrypted).unwrap();
    let mac_line = data.windows(4).position(|w| w == b"\n---").unwrap() + 1;
    let header_end = mac_line + data[mac_line..].iter().position(|b| *b == b'\n').unwrap() + 1;
    let payload = header_end + 16;
    // DE/EN: Kopf, MAC-Zeile, Nonce, ganze Nutzlast weg, Grenze nach erstem Chunk.
    // EN: header, MAC line, nonce, whole payload missing, boundary after the first chunk.
    for cut in [
        20,
        mac_line + 2,
        header_end + 8,
        payload,
        payload + 65_536 + 16,
    ] {
        let truncated = dir.path().join(format!("cut-{cut}"));
        let target = dir.path().join(format!("out-{cut}"));
        fs::write(&truncated, &data[..cut]).unwrap();
        assert_eq!(
            pqkeep::files::age_decrypt_file(&truncated, &target, &key),
            Err(Error::Decrypt),
            "cut at {cut}"
        );
        assert!(!target.exists());
    }
}
