//! DE: #412: Windows-Zwischendateien und veröffentlichter Klartext bleiben privat.
//! EN: #412: Windows staging files and published plaintext remain private.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::output::TempOutput;
use crate::fsutil::handle_of;
use std::fs::{File, OpenOptions};
use std::io::Write;

#[test]
fn secret_file_blocks_inheritance_and_data_opens_through_publication() {
    let root = tempfile::tempdir().unwrap();
    let ordinary = root.path().join("ordinary");
    File::create(&ordinary).unwrap();
    // DE: Positivkontrolle: Ein normal erzeugtes Objekt erbt die ACL des Testordners.
    // EN: Positive control: an ordinary object inherits the test directory's ACL.
    assert!(!pqkeep_platform::is_private_own(&File::open(&ordinary).unwrap()).unwrap());

    let target = root.path().join("plain.txt");
    let (output, mut file) = TempOutput::secret_file(&target).unwrap();
    let handle = handle_of(&file).unwrap();
    assert!(pqkeep_platform::is_private_own(&handle).unwrap());
    assert!(OpenOptions::new().read(true).open(output.path()).is_err());
    assert!(OpenOptions::new().write(true).open(output.path()).is_err());
    drop(handle);
    file.write_all(b"synthetic output").unwrap();
    file.sync_all().unwrap();
    drop(file);
    output.publish().unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"synthetic output");
    assert!(pqkeep_platform::is_private_own(&File::open(target).unwrap()).unwrap());
}
