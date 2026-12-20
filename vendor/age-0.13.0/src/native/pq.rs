//! The "pq" recipient type, native to age.

use std::collections::HashSet;
use std::fmt;

use age_core::{
    format::{FILE_KEY_BYTES, FileKey, Stanza},
    primitives::{bech32_decode, bech32_encode, bech32_encode_to_fmt, hpke_open, hpke_seal},
    secrecy::{ExposeSecret, SecretString},
};
use base64::{Engine, prelude::BASE64_STANDARD_NO_PAD};
use hpke::{Deserializable, Kem as _, Serializable};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use zeroize::Zeroize;

use crate::{
    error::{DecryptError, EncryptError},
    util::read::base64_arg,
};

use super::PQ_RECIPIENT_PREFIX as RECIPIENT_PREFIX;

const IDENTITY_PREFIX: bech32::Hrp = bech32::Hrp::parse_unchecked("AGE-SECRET-KEY-PQ-");

const MLKEM768X25519_RECIPIENT_TAG: &str = "mlkem768x25519";
const MLKEM768X25519_SALT: &str = "age-encryption.org/mlkem768x25519";

const ENCRYPTED_FILE_KEY_BYTES: usize = FILE_KEY_BYTES + 16;

type Kem = hpke::kem::XWingRejectNonContrib;

/// The hybrid post-quantum age identity type, which can decrypt files encrypted to the
/// corresponding [`Recipient`].
#[derive(Clone)]
pub struct Identity(<Kem as hpke::Kem>::PrivateKey);

impl std::str::FromStr for Identity {
    type Err = &'static str;

    /// Parses a hybrid post-quantum identity from a string.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        bech32_decode(
            s,
            |_| "invalid Bech32 encoding",
            |hrp| {
                (hrp.as_str() == IDENTITY_PREFIX.as_str())
                    .then_some(())
                    .ok_or("incorrect HRP")
            },
            |_, bytes| {
                if bytes.len() != 32 {
                    Err("incorrect identity length")
                } else {
                    let mut buf = Box::new([0; 32]);
                    for (dest, src) in buf.iter_mut().zip(bytes) {
                        *dest = src;
                    }
                    let identity = <Kem as hpke::Kem>::PrivateKey::from_bytes(buf.as_slice())
                        .map_err(|_| "invalid identity")
                        .map(Self);

                    // Clear intermediates
                    buf.zeroize();

                    identity
                }
            },
        )
    }
}

impl Identity {
    /// Generates a new identity.
    pub fn generate() -> Self {
        let (identity, _) = <Kem as hpke::Kem>::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
        Self(identity)
    }

    /// Serializes this identity as a string.
    pub fn to_string(&self) -> SecretString {
        let mut sk_bytes = self.0.to_bytes();
        let mut encoded = bech32_encode(IDENTITY_PREFIX, &sk_bytes);
        let ret = SecretString::from(encoded.to_uppercase());

        // Clear intermediates
        sk_bytes.zeroize();
        encoded.zeroize();

        ret
    }

    /// Returns the recipient key for this secret key.
    pub fn to_public(&self) -> Recipient {
        Recipient(Kem::sk_to_pk(&self.0))
    }

    // PQKeep patch (#478): raw seed access so identities can live in an encrypted key
    // container instead of a plaintext identity file. No format or algorithm change.

    /// Restores an identity from its 32-byte X-Wing seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, &'static str> {
        <Kem as hpke::Kem>::PrivateKey::from_bytes(seed.as_slice())
            .map_err(|_| "invalid identity")
            .map(Self)
    }

    /// Copies the 32-byte X-Wing seed into caller-provided storage.
    pub fn write_seed(&self, out: &mut [u8; 32]) {
        let mut sk_bytes = self.0.to_bytes();
        out.copy_from_slice(sk_bytes.as_slice());
        sk_bytes.zeroize();
    }
}

impl crate::Identity for Identity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        if stanza.tag != MLKEM768X25519_RECIPIENT_TAG {
            return None;
        }

        // Enforce valid and canonical stanza format.
        // https://c2sp.org/age#mlkem768x25519-recipient-stanza
        let enc = match &stanza.args[..] {
            [arg] => match base64_arg::<_, 1120, 1120>(arg)
                .and_then(|encoded| <Kem as hpke::Kem>::EncappedKey::from_bytes(&encoded).ok())
            {
                Some(enc) => enc,
                None => return Some(Err(DecryptError::InvalidHeader)),
            },
            _ => return Some(Err(DecryptError::InvalidHeader)),
        };
        if stanza.body.len() != ENCRYPTED_FILE_KEY_BYTES {
            return Some(Err(DecryptError::InvalidHeader));
        }

        match hpke_open::<Kem>(&enc, &self.0, MLKEM768X25519_SALT.as_bytes(), &stanza.body) {
            // The age specification states that "the file key can be decrypted with
            // OpenBase from HPKE". However, the CCTV age test vectors do not permit using
            // this single-shot API, and instead treat the inner `SetupBaseR` and `Open`
            // methods differently:
            // - Errors during `SetupBaseR` must be rejected as an invalid header, because
            //   the error would occur for every `pq` identity.
            // - Errors during `Open` must be non-fatal (we try to decrypt the recipient
            //   stanza with other `pq` identities), because we cannot tell which identity
            //   matches a particular stanza.
            //
            // `hpke` exposes errors from these two sub-methods with separate variant, so
            // we can implement this distinction even while calling `OpenBase`.
            Err(hpke::HpkeError::DecapError) => Some(Err(DecryptError::InvalidHeader)),
            res => res.ok().map(|pt| {
                Ok(FileKey::init_with_mut(|file_key| {
                    file_key.copy_from_slice(pt.expose_secret())
                }))
            }),
        }
    }
}

/// The hybrid post-quantum age recipient type. Files encrypted to this recipient can be
/// decrypted with the corresponding [`Identity`].
///
/// This recipient is safe against future cryptographically-relevant quantum computers,
/// and can only be used along with other post-quantum recipients.
///
/// This recipient type is anonymous, in the sense that an attacker can't tell from the
/// age-encrypted file alone if it is encrypted to a certain recipient.
#[derive(Clone, PartialEq, Eq)]
pub struct Recipient(<Kem as hpke::Kem>::PublicKey);

// PQKeep patch (#478): raw public key bytes for key containers; same validation as parsing.
impl Recipient {
    /// Parses a recipient from its raw X-Wing public key bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        let pk =
            <Kem as hpke::Kem>::PublicKey::from_bytes(bytes).map_err(|_| "invalid recipient")?;

        // No native PQ identity can produce a low-order X25519 public key.
        // Reject such recipients at import; Go age rejects them during encryption.
        let x25519 =
            x25519_dalek::PublicKey::from(*bytes.last_chunk().ok_or("invalid recipient")?);
        // Use a non-zero scalar for testing (so even if clamping were incorrectly
        // omitted, it would have contributory behaviour.)
        let scalar = x25519_dalek::StaticSecret::from([0x07; 32]);
        if !scalar.diffie_hellman(&x25519).was_contributory() {
            return Err("non-contributory X25519 recipient key");
        }

        Ok(Self(pk))
    }

    /// Returns the raw X-Wing public key bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }
}

impl std::str::FromStr for Recipient {
    type Err = &'static str;

    /// Parses a recipient key from a string.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        bech32_decode(
            s,
            |_| "invalid Bech32 encoding",
            |hrp| {
                (hrp.as_str() == RECIPIENT_PREFIX.as_str())
                    .then_some(())
                    .ok_or("incorrect HRP")
            },
            // PQKeep patch (#478): validation moved to `from_bytes`, unchanged.
            |_, bytes| Self::from_bytes(&bytes.collect::<Vec<_>>()),
        )
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        bech32_encode_to_fmt(f, RECIPIENT_PREFIX, &self.0.to_bytes())
    }
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl crate::Recipient for Recipient {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), EncryptError> {
        let (enc, ct) = hpke_seal::<Kem, _>(
            &self.0,
            MLKEM768X25519_SALT.as_bytes(),
            file_key.expose_secret(),
            &mut UnwrapErr(SysRng),
        );

        let encoded_enc = BASE64_STANDARD_NO_PAD.encode(enc.to_bytes());

        Ok((
            vec![Stanza {
                tag: MLKEM768X25519_RECIPIENT_TAG.to_owned(),
                args: vec![encoded_enc],
                body: ct,
            }],
            super::label_pq_only(),
        ))
    }
}
