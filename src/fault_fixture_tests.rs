//! Runtime fixtures for lib fault tests; assertions never print secret values.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use base64ct::{Base64, Encoding};
use zeroize::Zeroizing;

use crate::crypto::kdf::{KdfParams, MIN_ITERATIONS, MIN_MEMORY_KIB};
use crate::envelope::{self, KeyFile, Metadata, Overwrite, UnlockedKey};
use crate::fault_io_tests::{Action, Plan, Point};
use crate::passphrase::Passphrase;
use crate::security::{StrongPassphrase, generator};

pub(crate) fn plan(point: Point, action: Action) -> Plan {
    Plan {
        point,
        occurrence: 1,
        action,
    }
}

pub(crate) fn new_passphrase() -> StrongPassphrase {
    generator::generate(&generator::Options::default()).unwrap()
}

/// age key container with the smallest KDF parameters.
pub(crate) fn age_key(pass: &StrongPassphrase) -> KeyFile {
    let metadata = Metadata {
        name: "Fault test".into(),
        organization: None,
        company: None,
        department: None,
        account_type: None,
    };
    let params = KdfParams {
        memory_kib: MIN_MEMORY_KIB,
        iterations: MIN_ITERATIONS,
        parallelism: 1,
    };
    KeyFile::generate(pass, crate::AGE_HYBRID, &metadata, &params).unwrap()
}

/// Saves a new age key container; returns its passphrase and recipient.
pub(crate) fn age_key_file(path: &Path) -> (String, String) {
    let pass = new_passphrase();
    let key = age_key(&pass);
    envelope::save(&key, path, Overwrite::No).unwrap();
    let recipient = crate::age::age_key::recipient(key.public_key()).unwrap();
    (pass.as_ref().expose_str().to_owned(), recipient)
}

pub(crate) fn unlock(path: &Path, pass: &str) -> UnlockedKey {
    let (key, _) = envelope::load(path, &crate::KEY_ALGORITHMS).unwrap();
    key.unlock(&Passphrase::new(pass).unwrap()).unwrap()
}

pub(crate) struct Keys {
    pub old: KeyFile,
    pub new: KeyFile,
    pass: StrongPassphrase,
}

impl Keys {
    pub(crate) fn new() -> Self {
        let pass = new_passphrase();
        let (old, new) = (age_key(&pass), age_key(&pass));
        Self { old, new, pass }
    }

    pub(crate) fn credentials(&self) -> &[u8] {
        self.pass.as_ref().expose()
    }

    pub(crate) fn assert_valid(&self, path: &Path, expected: &KeyFile) {
        let loaded = envelope::load(path, &crate::KEY_ALGORITHMS).unwrap().0;
        assert!(loaded == *expected, "key changed");
        assert!(loaded.unlock(self.pass.as_ref()).is_ok(), "unlock failed");
    }

    pub(crate) fn assert_no_secrets(&self, message: &str) {
        assert_absent(message, self.pass.as_ref().expose());
        for key in [&self.old, &self.new] {
            let unlocked = key.unlock(self.pass.as_ref()).unwrap();
            assert_absent(message, unlocked.secret().expose());
        }
    }
}

fn assert_absent(message: &str, secret: &[u8]) {
    let hex = Zeroizing::new(hex::encode(secret));
    let base64 = Zeroizing::new(Base64::encode_string(secret));
    assert!(
        !message
            .as_bytes()
            .windows(secret.len())
            .any(|w| w == secret),
        "secret bytes"
    );
    assert!(!message.contains(hex.as_str()), "secret hex");
    assert!(!message.contains(base64.as_str()), "secret base64");
}

/// Concurrent process: different content of equal length in the same file.
pub(crate) fn rewrite_same_length(path: &Path) {
    use std::io::Write;
    // Older Linux stamps in ticks of a few milliseconds.
    std::thread::sleep(std::time::Duration::from_millis(50));
    let mut file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    let len = usize::try_from(file.metadata().unwrap().len()).unwrap();
    file.write_all(&vec![b'B'; len]).unwrap();
}

pub(crate) fn assert_no_temps(root: &Path) {
    assert!(
        std::fs::read_dir(root).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".tmp-")),
        "temporary leftovers"
    );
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
