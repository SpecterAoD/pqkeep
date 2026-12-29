//! One signature that is checked while its data is read once, inside a message (#619) or in a file of its own (#648),
//! and the rule for several of them.

use pgp::composed::SignedPublicKey;
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{PacketHeader, Signature, SignatureType};
use pgp::types::{Tag, VerifyingKey};
use sha2::digest::DynDigest;

use super::pgp_cert::rpgp;
use super::pgp_filter::{HASHES, SIGNING};
use super::pgp_verify::Signer;
use pqkeep_container::{Error, Result};

/// Signatures that may be from the given certificate; more are an error.
pub(super) const MAX_CANDIDATES: usize = 16;

/// Parses the body of a signature that passed the pre-filter.
pub(super) fn parse(mut body: &[u8]) -> Result<Signature> {
    let length = u32::try_from(body.len()).map_err(|_| Error::InvalidSignature)?;
    let header = PacketHeader::new_fixed(Tag::Signature, length);
    let signature = Signature::try_from_reader(header, &mut body).map_err(rpgp)?;
    if body.is_empty() {
        Ok(signature)
    } else {
        Err(Error::InvalidSignature)
    }
}

/// One valid signature is enough; otherwise the first reason that says more than "invalid".
pub(super) fn one_valid(results: impl Iterator<Item = Result<()>>) -> Result<()> {
    let mut failure = Error::InvalidSignature;
    for result in results {
        match result {
            Ok(()) => return Ok(()),
            Err(error) if failure == Error::InvalidSignature => failure = error,
            Err(_) => {}
        }
    }
    Err(failure)
}

/// A signature whose hash runs along with the data.
pub(super) struct Candidate {
    /// Number of open one-pass signatures including this one; `None`: the signature came before the data,
    /// or in a file of its own.
    pub(super) depth: Option<u64>,
    typ: SignatureType,
    hash: HashAlgorithm,
    pub(super) salt: Vec<u8>,
    pub(super) hasher: Box<dyn DynDigest + Send>,
    /// The last byte was CR (text signatures).
    cr: bool,
    /// Packet body in a message; empty until it was read.
    pub(super) signature: Vec<u8>,
}

impl Candidate {
    /// `None`: nothing [`Signer`] or rPGP would accept.
    pub(super) fn new(
        depth: Option<u64>,
        [typ, algorithm, hash]: [u8; 3],
        salt: &[u8],
    ) -> Option<Self> {
        let typ = SignatureType::from(typ);
        if !matches!(typ, SignatureType::Binary | SignatureType::Text)
            || !SIGNING.contains(&algorithm)
            || !HASHES.contains(&hash)
        {
            return None;
        }
        let hash = HashAlgorithm::from(hash);
        let mut hasher = hash.new_hasher().ok()?;
        hasher.update(salt);
        (hash.salt_len() == Some(salt.len())).then_some(Self {
            depth,
            typ,
            hash,
            salt: salt.to_vec(),
            hasher,
            cr: false,
            signature: Vec::new(),
        })
    }

    /// Text signatures cover line ends as CR LF; a lone CR stays (as in rPGP).
    pub(super) fn update(&mut self, data: &[u8]) {
        if self.typ == SignatureType::Binary {
            self.hasher.update(data);
            return;
        }
        for line in data.split_inclusive(|byte| *byte == b'\n') {
            let text = line.strip_suffix(b"\n").unwrap_or(line);
            self.hasher.update(text);
            self.cr = text.last().map_or(self.cr, |byte| *byte == b'\r');
            if text.len() < line.len() {
                self.hasher.update(if self.cr { b"\n" } else { b"\r\n" });
                self.cr = false;
            }
        }
    }

    /// The checks of rPGP's `Signature::verify`, with the hash of the data read so far; then the times. `strict`: the
    /// keys must also be valid now.
    pub(super) fn verify(
        mut self,
        key: &SignedPublicKey,
        signature: &Signature,
        strict: bool,
    ) -> Result<()> {
        let invalid = Error::InvalidSignature;
        let (Some(config), Some(value)) = (signature.config(), signature.signature()) else {
            return Err(invalid);
        };
        if config.typ != self.typ || config.hash_alg != self.hash {
            return Err(invalid);
        }
        let signer = Signer::find(key, signature)?;
        let trailer = config
            .hash_signature_data(&mut self.hasher)
            .and_then(|length| config.trailer(length))
            .map_err(|_| invalid.clone())?;
        self.hasher.update(&trailer);
        let hash = self.hasher.finalize();
        if signature.signed_hash_value().as_ref().map(|v| &v[..]) != hash.get(..2) {
            return Err(invalid);
        }
        match &signer.subkey {
            None => key.primary_key.verify(self.hash, &hash, value),
            Some((subkey, _)) => subkey.key.verify(self.hash, &hash, value),
        }
        .map_err(|_| invalid)?;
        signer.in_time(signature, strict)
    }
}
