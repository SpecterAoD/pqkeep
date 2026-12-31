//! Messages with chosen packets and chunk sizes for a key of our own.

use std::fs;
use std::path::Path;

use pgp::composed::RawSessionKey;
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{
    LiteralData, PacketTrait, PublicKeyEncryptedSessionKey, SymEncryptedProtectedData,
};
use pgp::ser::Serialize;
use pgp::types::KeyDetails;
use pqkeep_container::Error;
use pqkeep_container::envelope::{self, KeyFile, Metadata, Overwrite, UnlockedKey};
use pqkeep_container::passphrase::NewPassphrase;
use pqkeep_container::test_support::fixture::{min_params, new_passphrase};
use pqkeep_openpgp::Decrypted;
use tempfile::tempdir;

/// More than the whole locked region of 5 MiB.
#[allow(dead_code)] // not every test that uses this module needs it
pub const LARGE: usize = 9 * 1024 * 1024;

fn rng() -> rand::rand_core::UnwrapErr<rand::rngs::SysRng> {
    rand::rand_core::UnwrapErr(rand::rngs::SysRng)
}

fn own_key(dir: &Path) -> (UnlockedKey, u32, std::path::PathBuf) {
    let pass = new_passphrase();
    let meta = Metadata {
        name: "own <own@example.org>".into(),
        organization: None,
        company: None,
        department: None,
        account_type: None,
    };
    let file = KeyFile::generate(&pass, pqkeep_openpgp::PGP_HYBRID, &meta, &min_params()).unwrap();
    let path = dir.join("own.key.json");
    envelope::save(&file, &path, Overwrite::No).unwrap();
    let (loaded, _) = envelope::load(&path, &[pqkeep_openpgp::PGP_HYBRID]).unwrap();
    let created = pqkeep_openpgp::created_secs(loaded.created_utc()).unwrap();
    let unlocked = loaded.unlock(pass.passphrase()).unwrap();
    let certificate = dir.join("own.asc");
    pqkeep_openpgp::pgp_export(&unlocked, created, &meta.name, 730, &certificate).unwrap();
    (unlocked, created, certificate)
}

fn bytes(packet: &impl PacketTrait) -> Vec<u8> {
    let mut out = Vec::new();
    packet.to_writer_with_header(&mut out).unwrap();
    out
}

#[allow(dead_code)] // not used by every test program
pub fn literal(size: usize) -> Vec<u8> {
    bytes(&LiteralData::from_bytes("", vec![b'a'; size].into()).unwrap())
}

/// Recipient packet and SEIPD body with `packets` for the certificate file.
pub fn encrypted(
    certificate: &Path,
    session: &[u8; 32],
    packets: &[u8],
    aead: AeadAlgorithm,
    chunk: ChunkSize,
) -> (Vec<u8>, Vec<u8>) {
    let certificate = pqkeep_openpgp::load_certificate(certificate).unwrap();
    let recipient = certificate
        .public_subkeys
        .iter()
        .find(|sub| sub.key.algorithm().can_encrypt())
        .unwrap();
    let session: RawSessionKey = session[..].into();
    let head = bytes(
        &PublicKeyEncryptedSessionKey::from_session_key_v6(&mut rng(), &session, recipient, false)
            .unwrap(),
    );
    let data = SymEncryptedProtectedData::encrypt_seipdv2(
        &mut rng(),
        SymmetricKeyAlgorithm::AES256,
        aead,
        chunk,
        session.as_ref(),
        packets,
    )
    .unwrap();
    let mut body = Vec::new();
    data.to_writer(&mut body).unwrap();
    (head, body)
}

pub struct Own {
    dir: tempfile::TempDir,
    /// How often the recipient packet is repeated.
    pub recipients: usize,
    key: UnlockedKey,
    created: u32,
    certificate: std::path::PathBuf,
}

impl Own {
    pub fn new() -> Self {
        let dir = tempdir().unwrap();
        let (key, created, certificate) = own_key(dir.path());
        Self {
            dir,
            recipients: 1,
            key,
            created,
            certificate,
        }
    }

    /// The own certificate.
    #[allow(dead_code)] // not used by every test program
    pub fn certificate(&self) -> pgp::composed::SignedPublicKey {
        pqkeep_openpgp::load_certificate(&self.certificate).unwrap()
    }

    /// Encrypts `packets`, changes the SEIPD body with `change` and decrypts with PQKeep.
    #[allow(dead_code)] // not used by every test program
    pub fn decrypt(
        &self,
        packets: &[u8],
        (aead, chunk): (AeadAlgorithm, ChunkSize),
        change: impl FnOnce(&mut Vec<u8>),
    ) -> Result<Vec<u8>, Error> {
        self.decrypt_reporting(packets, (aead, chunk), change)
            .map(|(plain, _)| plain)
    }

    /// Like [`Own::decrypt`], with the report.
    #[allow(dead_code)] // not used by every test program
    pub fn decrypt_reporting(
        &self,
        packets: &[u8],
        mode: (AeadAlgorithm, ChunkSize),
        change: impl FnOnce(&mut Vec<u8>),
    ) -> Result<(Vec<u8>, Decrypted), Error> {
        self.decrypt_by(packets, mode, change, pqkeep_openpgp::pgp_decrypt_file)
    }

    /// Decrypts with `run` (source, target, key, creation time). There is an output only without an error.
    pub fn decrypt_by<T>(
        &self,
        packets: &[u8],
        (aead, chunk): (AeadAlgorithm, ChunkSize),
        change: impl FnOnce(&mut Vec<u8>),
        run: impl FnOnce(&Path, &Path, &UnlockedKey, u32) -> Result<T, Error>,
    ) -> Result<(Vec<u8>, T), Error> {
        let (head, mut body) = self.encrypt(packets, (aead, chunk));
        change(&mut body);
        let mut message = head.repeat(self.recipients);
        message.extend([0xD2, 0xFF]);
        message.extend(u32::try_from(body.len()).unwrap().to_be_bytes());
        message.extend(body);
        self.decrypt_message(&message, run)
    }

    /// Recipient packet and SEIPD body (without header) with `packets`.
    pub fn encrypt(
        &self,
        packets: &[u8],
        (aead, chunk): (AeadAlgorithm, ChunkSize),
    ) -> (Vec<u8>, Vec<u8>) {
        let session = pqkeep_container::crypto::rng::array().unwrap();
        encrypted(&self.certificate, &session, packets, aead, chunk)
    }

    /// Like [`Own::decrypt_by`] with the complete message.
    pub fn decrypt_message<T>(
        &self,
        message: &[u8],
        run: impl FnOnce(&Path, &Path, &UnlockedKey, u32) -> Result<T, Error>,
    ) -> Result<(Vec<u8>, T), Error> {
        let source = self.dir.path().join("message.pgp");
        let target = self.dir.path().join("out");
        fs::write(&source, message).unwrap();
        let result = run(&source, &target, &self.key, self.created);
        assert_eq!(result.is_ok(), target.exists());
        // Nor a leftover under another name.
        let files = fs::read_dir(self.dir.path()).unwrap().count();
        assert_eq!(files, 3 + usize::from(result.is_ok()));
        result.map(|report| {
            let plain = fs::read(&target).unwrap();
            fs::remove_file(&target).unwrap();
            (plain, report)
        })
    }
}
