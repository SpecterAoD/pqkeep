//! Encrypts `OpenPGP` files for certificates (#479), if wanted with a signature inside (#619).

use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use pgp::composed::{MessageBuilder, SignedPublicSubKey, SignedSecretKey};
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::{Fingerprint, KeyDetails, Password};
use secretrun::Public;

use super::pgp_cert::{encryption_subkey, load_certificate, signature_subpackets};
use super::pgp_io::pgp_key;
use super::pgp_signer::HedgedSigner;
use pqkeep_container::crypto::SecretBytes;
use pqkeep_container::crypto::guarded::{CRYPTO, OK, Outcome, io, protected};
use pqkeep_container::envelope::UnlockedKey;
use pqkeep_container::io::{OutputFile, TempOutput, stamped_file};
use pqkeep_container::{Error, Result};

#[cfg(test)]
#[path = "pgp_encrypt_tests.rs"]
pub(super) mod tests;

/// Encryption subkey and fingerprint of the certificate it belongs to.
type Recipient<'a> = (&'a SignedPublicSubKey, Fingerprint);

fn encrypt_inner(
    source: &File,
    target: &mut OutputFile,
    recipients: &[Recipient],
    signer: Option<&SignedSecretKey>,
) -> Outcome {
    let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
    let hedged = signer.map(|key| HedgedSigner(&key.primary_key));
    let mut builder = MessageBuilder::from_reader("", BufReader::new(source)).seipd_v2(
        &mut rng,
        SymmetricKeyAlgorithm::AES256,
        AeadAlgorithm::Ocb,
        ChunkSize::default(),
    );
    for (sub, _) in recipients {
        if builder.encrypt_to_key(&mut rng, sub).is_err() {
            return CRYPTO;
        }
    }
    if let Some(hedged) = &hedged {
        let intended = recipients
            .iter()
            .map(|(_, fingerprint)| fingerprint.clone());
        let Ok(subpackets) = signature_subpackets(hedged.fingerprint(), intended) else {
            return CRYPTO;
        };
        builder.sign_with_subpackets(
            hedged,
            Password::empty(),
            HashAlgorithm::Sha3_512,
            subpackets,
        );
    }
    match builder.to_writer(&mut rng, &mut *target) {
        Ok(()) => target.sync_all().map_or_else(|e| io(&e), |()| OK),
        Err(pgp::errors::Error::IO { source, .. }) => io(&source),
        Err(_) => CRYPTO,
    }
}

/// Encrypts a regular file for 1–64 RFC 9980 certificates (binary, SEIPD v2).
///
/// # Errors
/// Certificate not allowed or invalid, source/target errors, memory lock.
pub fn pgp_encrypt_file(source: &Path, target: &Path, certificates: &[&Path]) -> Result<()> {
    encrypt(source, target, certificates, None)
}

/// Like [`pgp_encrypt_file`], with a signature of `key` inside the message that names the recipients. Check it with
/// [`pgp_decrypt_verify_file`](crate::pgp_decrypt_verify_file).
///
/// # Errors
/// Like [`pgp_encrypt_file`]; also wrong key type. There is never an unsigned output.
pub fn pgp_encrypt_sign_file(
    source: &Path,
    target: &Path,
    certificates: &[&Path],
    key: &UnlockedKey,
    created: u32,
) -> Result<()> {
    encrypt(source, target, certificates, Some((pgp_key(key)?, created)))
}

fn encrypt(
    source: &Path,
    target: &Path,
    certificates: &[&Path],
    signer: Option<(&SecretBytes, u32)>,
) -> Result<()> {
    if certificates.is_empty() || certificates.len() > 64 {
        return Err(Error::InvalidInput {
            field: "recipients",
        });
    }
    let certificates = certificates
        .iter()
        .map(|path| load_certificate(path))
        .collect::<Result<Vec<_>>>()?;
    // Every recipient needs a usable subkey.
    let recipients = certificates
        .iter()
        .map(|certificate| Ok((encryption_subkey(certificate)?, certificate.fingerprint())))
        .collect::<Result<Vec<_>>>()?;
    let (source, stamp) = stamped_file(source)?;
    let (output, mut file) = TempOutput::file(target)?;
    let shared = (&source, &mut file, &recipients[..]);
    match signer {
        None => protected(
            Public(shared),
            |Public((source, target, recipients))| encrypt_inner(source, target, recipients, None),
            Error::Crypto,
        ),
        Some((secret, created)) => protected(
            (secret, Public((shared, created))),
            |(secret, Public(((source, target, recipients), created)))| {
                match crate::pgp_key::signed_key(secret.expose(), created, "pqkeep", None) {
                    Ok(key) => encrypt_inner(source, target, recipients, Some(&key)),
                    Err(_) => CRYPTO,
                }
            },
            Error::Crypto,
        ),
    }?;
    stamp.ensure_unchanged(&source)?;
    output.publish()
}
