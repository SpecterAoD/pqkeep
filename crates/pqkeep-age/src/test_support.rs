//! Only for tests: age key files and age round trips for the fault tests; assertions never print secret values.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::must_use_candidate
)]

use std::path::{Path, PathBuf};

use pqkeep_container::envelope::{self, KeyFile, Overwrite, UnlockedKey};
use pqkeep_container::passphrase::{NewPassphrase, Passphrase};
use pqkeep_container::test_support::fixture::{TestPassphrase, assert_absent, key_file};

pub use pqkeep_container::test_support::fixture::{
    Keys, assert_no_temps, new_passphrase, plan, rewrite_same_length,
};

/// age key container with the smallest KDF parameters.
pub fn age_key(pass: &TestPassphrase) -> KeyFile {
    key_file(pass, crate::AGE_HYBRID)
}

/// Saves a new age key container; returns its passphrase and recipient.
pub fn age_key_file(path: &Path) -> (String, String) {
    let pass = new_passphrase();
    let key = age_key(&pass);
    envelope::save(&key, path, Overwrite::No).unwrap();
    let recipient = crate::age_key::recipient(key.public_key()).unwrap();
    (pass.passphrase().expose_str().to_owned(), recipient)
}

pub fn unlock(path: &Path, pass: &str) -> UnlockedKey {
    let (key, _) = envelope::load(path, &[crate::AGE_HYBRID]).unwrap();
    key.unlock(&Passphrase::new(pass).unwrap()).unwrap()
}

/// Source file and age key container; `encrypted` is only written by [`Self::encrypt`].
pub struct AgeCase {
    pub root: tempfile::TempDir,
    pub source: PathBuf,
    pub encrypted: PathBuf,
    pub recipient: String,
    pass: String,
}

impl AgeCase {
    pub fn new(size: usize) -> Self {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        std::fs::write(&source, vec![0x5a; size]).unwrap();
        let (pass, recipient) = age_key_file(&root.path().join("age.key.json"));
        Self {
            source,
            encrypted: root.path().join("encrypted"),
            root,
            recipient,
            pass,
        }
    }

    pub fn credentials(&self) -> &[u8] {
        self.pass.as_bytes()
    }

    pub fn encrypt(&self) -> pqkeep_container::Result<()> {
        crate::age_encrypt_file(&self.source, &self.encrypted, &[&self.recipient])
    }

    pub fn unlock(&self) -> UnlockedKey {
        unlock(&self.root.path().join("age.key.json"), &self.pass)
    }

    pub fn assert_valid(&self, output: &Path) {
        crate::age_decrypt_file(&self.encrypted, output, &self.unlock()).unwrap();
        self.assert_plaintext(output);
    }

    pub fn assert_plaintext(&self, output: &Path) {
        assert!(
            std::fs::read(&self.source).unwrap() == std::fs::read(output).unwrap(),
            "output changed"
        );
    }

    pub fn assert_no_secrets(&self, message: &str) {
        assert_absent(message, self.pass.as_bytes());
        assert_absent(message, self.unlock().secret().expose());
    }
}
