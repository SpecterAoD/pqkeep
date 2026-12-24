//! age key files and age round trips for the fault tests; assertions never print secret values.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use crate::envelope::{self, KeyFile, Overwrite, UnlockedKey};
use crate::passphrase::{NewPassphrase, Passphrase};
use pqkeep_container::test_support::fixture::{TestPassphrase, assert_absent, key_file};

pub(crate) use pqkeep_container::test_support::fixture::{
    Keys, assert_no_temps, new_passphrase, plan, rewrite_same_length,
};

/// age key container with the smallest KDF parameters.
pub(crate) fn age_key(pass: &TestPassphrase) -> KeyFile {
    key_file(pass, crate::AGE_HYBRID)
}

/// Saves a new age key container; returns its passphrase and recipient.
pub(crate) fn age_key_file(path: &Path) -> (String, String) {
    let pass = new_passphrase();
    let key = age_key(&pass);
    envelope::save(&key, path, Overwrite::No).unwrap();
    let recipient = crate::age::age_key::recipient(key.public_key()).unwrap();
    (pass.passphrase().expose_str().to_owned(), recipient)
}

pub(crate) fn unlock(path: &Path, pass: &str) -> UnlockedKey {
    let (key, _) = envelope::load(path, &crate::KEY_ALGORITHMS).unwrap();
    key.unlock(&Passphrase::new(pass).unwrap()).unwrap()
}

/// Source file and age key container; `encrypted` is only written by [`Self::encrypt`].
pub(crate) struct AgeCase {
    pub root: tempfile::TempDir,
    pub source: PathBuf,
    pub encrypted: PathBuf,
    pub recipient: String,
    pass: String,
}

impl AgeCase {
    pub(crate) fn new(size: usize) -> Self {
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

    pub(crate) fn credentials(&self) -> &[u8] {
        self.pass.as_bytes()
    }

    pub(crate) fn encrypt(&self) -> crate::Result<()> {
        crate::age::age_encrypt_file(&self.source, &self.encrypted, &[&self.recipient])
    }

    pub(crate) fn unlock(&self) -> UnlockedKey {
        unlock(&self.root.path().join("age.key.json"), &self.pass)
    }

    pub(crate) fn assert_valid(&self, output: &Path) {
        crate::age::age_decrypt_file(&self.encrypted, output, &self.unlock()).unwrap();
        self.assert_plaintext(output);
    }

    pub(crate) fn assert_plaintext(&self, output: &Path) {
        assert!(
            std::fs::read(&self.source).unwrap() == std::fs::read(output).unwrap(),
            "output changed"
        );
    }

    pub(crate) fn assert_no_secrets(&self, message: &str) {
        assert_absent(message, self.pass.as_bytes());
        assert_absent(message, self.unlock().secret().expose());
    }
}
