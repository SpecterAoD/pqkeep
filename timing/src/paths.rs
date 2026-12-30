//! The ways through PQKeep itself, inside `secretrun::run`, with the key material or passphrase key marked.

use std::path::{Path, PathBuf};

use pqkeep_container::crypto::kdf::{KdfParams, MIN_ITERATIONS, MIN_MEMORY_KIB, PARALLELISM};
use pqkeep_container::crypto::{KeyAlgorithm, SecretBytes, aead, kdf, rng};
use pqkeep_container::envelope::{KeyFile, Metadata, UnlockedKey};
use pqkeep_container::passphrase::{Passphrase, UncheckedPassphrase};
use pqkeep_openpgp::{PGP_HYBRID, PGP_HYBRID_LEVEL5};
use tempfile::TempDir;

use crate::Case;
use crate::checks::random;
use crate::memcheck::{secret, tracked};

pub const CASES: &[Case] = &[
    ("run-container-seal", container_seal),
    ("run-container-open", || container_open(false)),
    ("run-container-open-damaged", || container_open(true)),
    ("run-kdf", derive),
    ("run-pgp-public", || public_key(PGP_HYBRID)),
    ("run-pgp-public-level5", || public_key(PGP_HYBRID_LEVEL5)),
    ("run-pgp-sign", || sign(PGP_HYBRID)),
    ("run-pgp-sign-level5", || sign(PGP_HYBRID_LEVEL5)),
    ("run-pgp-decrypt", || decrypt(PGP_HYBRID)),
    ("run-pgp-decrypt-level5", || decrypt(PGP_HYBRID_LEVEL5)),
];

pub const CREATED: u32 = 1_700_000_000;
const PARAMS: KdfParams = KdfParams {
    memory_kib: MIN_MEMORY_KIB,
    iterations: MIN_ITERATIONS,
    parallelism: PARALLELISM,
};

fn secret_copy(bytes: &[u8]) -> SecretBytes {
    SecretBytes::from_slice(bytes).expect("secret memory")
}

fn container_seal() {
    let (mut key, mut plain) = (secret_copy(&random::<32>()), random::<160>());
    secret(key.expose_mut());
    secret(&mut plain);
    tracked(
        &aead::seal(&key, &plain, b"header")
            .expect("encryption")
            .ciphertext,
    );
}

fn container_open(damaged: bool) {
    let mut key = secret_copy(&random::<32>());
    let mut sealed = aead::seal(&key, &random::<160>(), b"header").expect("encryption");
    sealed.ciphertext[0] ^= u8::from(damaged);
    secret(key.expose_mut());
    let opened = aead::open(&key, &sealed.nonce, &sealed.ciphertext, b"header");
    assert_eq!(opened.is_err(), damaged);
}

fn derive() {
    let mut passphrase = secret_copy(&random::<20>());
    secret(passphrase.expose_mut());
    tracked(
        kdf::derive(&passphrase, &random::<32>(), &PARAMS)
            .expect("argon2")
            .expose(),
    );
}

fn public_key(algorithm: KeyAlgorithm) {
    let mut material = rng::secret(algorithm.secret_len()).expect("random");
    secret(material.expose_mut());
    tracked(&algorithm.public_from_secret(&material).expect("public key"));
}

/// A key, a directory and a file in it.
pub struct Fixture {
    pub key: UnlockedKey,
    directory: TempDir,
}

impl Fixture {
    fn new(algorithm: KeyAlgorithm) -> Self {
        let passphrase = Passphrase::new(&pqkeep_container::envelope::hex_encode(&random::<16>()))
            .expect("passphrase");
        let metadata = Metadata {
            name: "probe".into(),
            ..Metadata::default()
        };
        let unchecked = UncheckedPassphrase(&passphrase);
        let file = KeyFile::generate(&unchecked, algorithm, &metadata, &PARAMS).expect("key file");
        let key = file.unlock(&passphrase).expect("unlock");
        let directory = TempDir::new().expect("directory");
        std::fs::write(directory.path().join("plain"), random::<1000>()).expect("file");
        Self { key, directory }
    }

    /// Marks the key material. It is only readable here, the request changes no byte.
    fn mark(&self) {
        crate::memcheck::secret_at(self.key.secret().expose());
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }
}

fn sign(algorithm: KeyAlgorithm) {
    let fixture = Fixture::new(algorithm);
    fixture.mark();
    let (source, target) = (fixture.path("plain"), fixture.path("signature"));
    let signed = pqkeep_openpgp::pgp_sign_file(&source, &target, &fixture.key, CREATED);
    signed.expect("signature");
}

/// A key and a file encrypted for it.
pub fn sealed_file(algorithm: KeyAlgorithm) -> (Fixture, PathBuf) {
    let fixture = Fixture::new(algorithm);
    let (certificate, sealed) = (fixture.path("certificate"), fixture.path("sealed"));
    pqkeep_openpgp::pgp_export(&fixture.key, CREATED, "probe", 730, &certificate).expect("export");
    let certificates: [&Path; 1] = [&certificate];
    pqkeep_openpgp::pgp_encrypt_file(&fixture.path("plain"), &sealed, &certificates)
        .expect("encryption");
    (fixture, sealed)
}

fn decrypt(algorithm: KeyAlgorithm) {
    let (fixture, sealed) = sealed_file(algorithm);
    fixture.mark();
    let target = fixture.path("decrypted");
    let decrypted = pqkeep_openpgp::pgp_decrypt_file(&sealed, &target, &fixture.key, CREATED);
    assert!(!decrypted.expect("decryption").unverified_signature);
}
