//! Targets on file systems without effective permissions (FAT mount masks, #412): secrets are
//! refused where others could read them, public data is not.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::Write;
use std::path::Path;

use crate::test_support::{AgeCase, Keys};
use crate::{age_decrypt_file, age_encrypt_file};
use pqkeep_container::Error;
use pqkeep_container::envelope::{Overwrite, save, write_atomic};
use pqkeep_container::io::TempOutput;
use pqkeep_container::test_support::switches::fat_masks;

const READABLE: u32 = 0o022;
const PRIVATE: u32 = 0o077;
const REFUSED: Error = Error::InvalidInput {
    field: "readable_by_others",
};

fn is_empty(dir: &Path) -> bool {
    fs::read_dir(dir).unwrap().next().is_none()
}

#[test]
fn plaintext_is_refused_where_others_could_read_it() {
    let case = AgeCase::new(100);
    case.encrypt().unwrap();
    let key = case.unlock();
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    {
        let _fat = fat_masks(READABLE, PRIVATE);
        assert_eq!(age_decrypt_file(&case.encrypted, &out, &key), Err(REFUSED));
        assert!(is_empty(dir.path()));
    }
    let _fat = fat_masks(PRIVATE, PRIVATE);
    age_decrypt_file(&case.encrypted, &out, &key).unwrap();
    case.assert_plaintext(&out);
}

#[test]
fn key_file_is_refused_where_others_could_read_it() {
    let keys = Keys::new(crate::AGE_HYBRID);
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("key.json");
    {
        let _fat = fat_masks(READABLE, PRIVATE);
        assert_eq!(save(&keys.old, &target, Overwrite::No), Err(REFUSED));
        assert!(is_empty(dir.path()));
    }
    let _fat = fat_masks(PRIVATE, PRIVATE);
    save(&keys.old, &target, Overwrite::No).unwrap();
    keys.assert_valid(&target, &keys.old);
}

#[test]
fn public_data_is_written_where_others_can_read_it() {
    let case = AgeCase::new(100);
    let dir = tempfile::tempdir().unwrap();
    let _fat = fat_masks(READABLE, PRIVATE);
    let encrypted = dir.path().join("encrypted");
    age_encrypt_file(&case.source, &encrypted, &[&case.recipient]).unwrap();
    assert!(encrypted.is_file());
    let public = dir.path().join("public.json");
    write_atomic(&public, b"{}", Overwrite::No).unwrap();
    assert_eq!(fs::read(&public).unwrap(), b"{}");
}

#[test]
fn unprotected_file_requires_explicit_opt_in_and_does_not_leak_between_threads() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("plain");
    let _fat = fat_masks(READABLE, PRIVATE);
    assert_eq!(TempOutput::secret_file(&target).err(), Some(REFUSED));
    assert!(!target.exists());
    assert!(!pqkeep_container::io::allow_unprotected_target(true));
    let (output, mut file) = TempOutput::secret_file(&target).unwrap();
    file.write_all(b"synthetic output").unwrap();
    file.sync_all().unwrap();
    drop(file);
    output.publish().unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"synthetic output");
    std::thread::spawn(|| {
        let root = tempfile::tempdir().unwrap();
        let _fat = fat_masks(READABLE, PRIVATE);
        assert!(TempOutput::secret_file(&root.path().join("other")).is_err());
    })
    .join()
    .unwrap();
    assert!(pqkeep_container::io::allow_unprotected_target(false));
    assert!(TempOutput::secret_file(&root.path().join("again")).is_err());
}
