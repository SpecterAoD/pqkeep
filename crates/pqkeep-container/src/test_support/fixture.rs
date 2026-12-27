//! Small key files and shared assertions; assertions never print secret values.
#![allow(clippy::unwrap_used)]

use std::path::Path;

use base64ct::{Base64, Encoding};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use super::faults::{Action, Plan, Point};
use crate::crypto::kdf::{KdfParams, MIN_ITERATIONS, MIN_MEMORY_KIB, PARALLELISM};
use crate::crypto::{KeyAlgorithm, rng};
use crate::envelope::{self, KeyFile, Metadata, hex_encode};
use crate::passphrase::{NewPassphrase, Passphrase};

/// Key kind without a use outside the tests: the "public key" is a hash of the secret.
pub const KEY: KeyAlgorithm = KeyAlgorithm::new("TEST-SHA3-256", 32, 32, |secret| {
    Ok(Sha3_256::digest(secret.expose()).to_vec())
});

/// Random passphrase of a test.
pub struct TestPassphrase(Passphrase);

impl TestPassphrase {
    pub fn new(text: &str) -> Self {
        Self(Passphrase::new(text).unwrap())
    }
}

impl NewPassphrase for TestPassphrase {
    fn passphrase(&self) -> &Passphrase {
        &self.0
    }
}

pub fn new_passphrase() -> TestPassphrase {
    let random = rng::array::<16>().unwrap();
    TestPassphrase::new(&hex_encode(&random))
}

pub fn plan(point: Point, action: Action) -> Plan {
    Plan {
        point,
        occurrence: 1,
        action,
    }
}

/// Smallest permitted parameters (fastest valid case).
pub fn min_params() -> KdfParams {
    KdfParams {
        memory_kib: MIN_MEMORY_KIB,
        iterations: MIN_ITERATIONS,
        parallelism: PARALLELISM,
    }
}

/// Key file with the smallest KDF parameters.
pub fn key_file(pass: &impl NewPassphrase, algorithm: KeyAlgorithm) -> KeyFile {
    let metadata = Metadata {
        name: "Fault test".into(),
        organization: None,
        company: None,
        department: None,
        account_type: None,
    };
    KeyFile::generate(pass, algorithm, &metadata, &min_params()).unwrap()
}

/// Two key files of the same kind and passphrase.
pub struct Keys {
    pub old: KeyFile,
    pub new: KeyFile,
    algorithm: KeyAlgorithm,
    pass: TestPassphrase,
}

impl Keys {
    pub fn new(algorithm: KeyAlgorithm) -> Self {
        let pass = new_passphrase();
        let (old, new) = (key_file(&pass, algorithm), key_file(&pass, algorithm));
        Self {
            old,
            new,
            algorithm,
            pass,
        }
    }

    pub fn pass(&self) -> &TestPassphrase {
        &self.pass
    }

    pub fn credentials(&self) -> &[u8] {
        self.pass.0.expose()
    }

    pub fn assert_valid(&self, path: &Path, expected: &KeyFile) {
        let loaded = envelope::load(path, &[self.algorithm]).unwrap().0;
        assert!(loaded == *expected, "key changed");
        assert!(loaded.unlock(&self.pass.0).is_ok(), "unlock failed");
    }

    pub fn assert_no_secrets(&self, message: &str) {
        assert_absent(message, self.pass.0.expose());
        for key in [&self.old, &self.new] {
            let unlocked = key.unlock(&self.pass.0).unwrap();
            assert_absent(message, unlocked.secret().expose());
        }
    }
}

pub fn assert_absent(message: &str, secret: &[u8]) {
    let hex = Zeroizing::new(hex_encode(secret));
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

pub fn assert_no_temps(root: &Path) {
    assert!(
        std::fs::read_dir(root).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".tmp-")),
        "temporary leftovers"
    );
}

/// Concurrent process: different content of equal length in the same file.
pub fn rewrite_same_length(path: &Path) {
    use std::io::Write;
    // Older Linux stamps in ticks of a few milliseconds.
    std::thread::sleep(std::time::Duration::from_millis(50));
    let mut file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    let len = usize::try_from(file.metadata().unwrap().len()).unwrap();
    file.write_all(&vec![b'B'; len]).unwrap();
}
