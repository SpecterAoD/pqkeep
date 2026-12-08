//! DE: Review #440: Auf FAT bestimmen `fmask`/`dmask` die Rechte, nicht `0600`/`0700`. Geheime
//! Ausgaben (Klartext aus Datei-, Strom- und Ordnerarchiven, Schlüssel-, Faktordateien) werden
//! abgelehnt, wenn andere sie lesen oder betreten könnten – bevor Geheimes geschrieben wird.
//! Verschlüsseltes und öffentliche Schlüssel bleiben erlaubt.
//! EN: Review #440: on FAT, `fmask`/`dmask` decide the permissions, not `0600`/`0700`. Secret
//! outputs (plaintext from file, stream and directory archives, key and factor files) are refused
//! if others could read or enter them – before anything secret is written. Ciphertext and public
//! keys stay allowed.
#![allow(clippy::unwrap_used)]
use super::race_tests::{encrypt, pass};
use crate::files::{self, Unlock};
use crate::fs_test_switches::fat_masks;
use crate::security::StrongPassphrase;
use std::fs;
use std::path::{Path, PathBuf};

const READABLE: u32 = 0o022;
const PRIVATE: u32 = 0o077;

fn refused<T: std::fmt::Debug>(result: &crate::Result<T>) -> bool {
    matches!(
        result,
        Err(crate::Error::InvalidInput {
            field: "readable_by_others"
        })
    )
}

/// DE: Archiv in `root/in`, Ausgaben in `root/out` (nur dort gelten die Masken).
/// EN: Archive in `root/in`, outputs in `root/out` (masks only matter there).
fn sealed(root: &Path, kind: &str, pass: &StrongPassphrase) -> (PathBuf, PathBuf) {
    let input = root.join("in");
    fs::create_dir(&input).unwrap();
    let archive = input.join("archive.pqkf");
    match kind {
        "dir" => {
            let src = input.join("src");
            fs::create_dir(&src).unwrap();
            fs::write(src.join("a"), b"geheim / secret").unwrap();
            encrypt(&src, &archive, pass).unwrap();
        }
        "stream" => {
            let params = crate::crypto::kdf::KdfParams {
                memory_kib: crate::crypto::kdf::MIN_MEMORY_KIB,
                iterations: crate::crypto::kdf::MIN_ITERATIONS,
                parallelism: 1,
            };
            let p = files::Protection::Passphrase {
                passphrase: pass,
                params,
            };
            let mut data: &[u8] = b"geheim / secret";
            files::encrypt_stream_to(
                &mut data,
                &archive,
                &p,
                None,
                files::EncryptOptions::default(),
            )
            .unwrap();
        }
        _ => {
            let src = input.join("src");
            fs::write(&src, b"geheim / secret").unwrap();
            encrypt(&src, &archive, pass).unwrap();
        }
    }
    let out = root.join("out");
    fs::create_dir(&out).unwrap();
    (archive, out)
}

fn decrypt_with_masks(
    kind: &str,
    fmask: u32,
    dmask: u32,
) -> (crate::Result<files::Report>, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let pass = pass();
    let (archive, out) = sealed(root.path(), kind, &pass);
    let target = out.join("plain");
    let result = {
        let _fat = fat_masks(fmask, dmask);
        files::decrypt(&archive, &target, &Unlock::Passphrase(pass.as_ref()))
    };
    let left = fs::read_dir(&out).unwrap().count();
    assert!(result.is_ok() || left == 0, "Reste / leftovers: {left}");
    (result, root.keep())
}

#[test]
fn race_338_plaintext_file_on_readable_fat_is_refused() {
    let (result, root) = decrypt_with_masks("file", READABLE, PRIVATE);
    assert!(refused(&result), "{result:?}");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn race_338_plaintext_stream_on_readable_fat_is_refused() {
    let (result, root) = decrypt_with_masks("stream", READABLE, PRIVATE);
    assert!(refused(&result), "{result:?}");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn race_338_plaintext_directory_on_enterable_fat_is_refused() {
    let (result, root) = decrypt_with_masks("dir", PRIVATE, READABLE);
    assert!(refused(&result), "{result:?}");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn race_338_plaintext_files_in_a_directory_on_readable_fat_are_refused() {
    let (result, root) = decrypt_with_masks("dir", READABLE, PRIVATE);
    assert!(refused(&result), "{result:?}");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn race_338_plaintext_on_private_fat_works() {
    for kind in ["file", "stream", "dir"] {
        let (result, root) = decrypt_with_masks(kind, PRIVATE, PRIVATE);
        assert!(result.is_ok(), "{kind}: {result:?}");
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn race_338_original_name_on_readable_fat_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let pass = pass();
    let (archive, out) = sealed(root.path(), "file", &pass);
    let _fat = fat_masks(READABLE, PRIVATE);
    let choose = |p: &Path| Some(p.to_path_buf());
    let unlock = Unlock::Passphrase(pass.as_ref());
    let result = files::decrypt_original(&archive, &out, &unlock, None, &choose);
    assert!(refused(&result), "{result:?}");
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
}

#[test]
fn race_338_key_and_factor_on_readable_fat_are_refused() {
    let root = tempfile::tempdir().unwrap();
    let keys = crate::fault_fixture_tests::Keys::new(false);
    let _fat = fat_masks(READABLE, PRIVATE);
    let key = root.path().join("key.json");
    let saved = crate::envelope::io::save(&keys.old, &key, crate::envelope::io::Overwrite::No);
    assert!(refused(&saved), "{saved:?}");
    let factor = crate::crypto::factor::Factor::create(&root.path().join("factor"));
    assert!(refused(&factor), "{factor:?}");
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
}

#[test]
fn race_338_ciphertext_and_public_key_on_readable_fat_work() {
    let root = tempfile::tempdir().unwrap();
    let pass = pass();
    let src = root.path().join("src");
    fs::write(&src, b"inhalt / content").unwrap();
    let _fat = fat_masks(READABLE, READABLE);
    encrypt(&src, &root.path().join("archive.pqkf"), &pass).unwrap();
    // DE: Öffentliche Schlüssel und Signaturen laufen über `write_atomic` (nicht geheim).
    // EN: Public keys and signatures go through `write_atomic` (not secret).
    let public = root.path().join("pub.json");
    crate::envelope::write_atomic(&public, b"{}", crate::envelope::Overwrite::No).unwrap();
    assert!(public.is_file());
}
