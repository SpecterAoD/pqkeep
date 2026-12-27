//! Decrypts SEIPD v2 (RFC 9580, 5.13.2) with one chunk in memory. rPGP holds two chunks and grows that
//! buffer; with the largest chunk size (4 MiB) it does not fit a locked region of reasonable size.

use std::fmt;
use std::io::{BufRead, Error, ErrorKind, Read, Result};
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::BytesMut;
use hkdf::Hkdf;
use pgp::composed::{Edata, Esk, Message, PlainSessionKey, SignedSecretKey};
use pgp::crypto::aead::{AeadAlgorithm, ChunkSize};
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{ProtectedDataConfig, SymEncryptedProtectedDataConfig};
use pgp::types::{DecryptionKey, EskType, Password};
use sha2::Sha256;
use zeroize::Zeroizing;

const TAG: usize = 16;

/// Plaintext of an encrypted message. Each chunk is authenticated before it is returned, the last one
/// only together with the end of the message.
pub(super) struct Decryptor<'a> {
    /// The undecrypted message: yields the SEIPD body and refuses anything after it.
    source: Message<'a>,
    aead: AeadAlgorithm,
    key: Zeroizing<[u8; 32]>,
    nonce: Zeroizing<Vec<u8>>,
    info: [u8; 5],
    chunk: usize,
    /// Never grows: a second buffer would not fit.
    buffer: BytesMut,
    capacity: usize,
    /// Start of the plaintext in `buffer` not yet returned.
    position: usize,
    /// Bytes read beyond the current chunk (possibly the final tag).
    carry: Option<[u8; TAG]>,
    index: u64,
    written: u64,
    state: State,
    verified: &'a AtomicBool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Reading,
    Done,
    Failed,
}

impl fmt::Debug for Decryptor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decryptor").finish_non_exhaustive()
    }
}

fn damaged(reason: &'static str) -> Error {
    Error::new(ErrorKind::InvalidData, reason)
}

/// The session key for `key`. Like rPGP, refuses recipient packets that yield different ones.
fn session_key(esk: &[Esk], key: &SignedSecretKey) -> Option<Zeroizing<[u8; 32]>> {
    let mut found: Option<Zeroizing<[u8; 32]>> = None;
    for packet in esk {
        let Esk::PublicKeyEncryptedSessionKey(packet) = packet else {
            continue;
        };
        for subkey in &key.secret_subkeys {
            if !packet.match_identity(subkey.key.public_key()) {
                continue;
            }
            let values = packet.values().ok()?;
            let plain = subkey.key.decrypt(&Password::empty(), values, EskType::V6);
            let Ok(Ok(PlainSessionKey::V6 { ref key })) = plain else {
                continue;
            };
            let key = Zeroizing::new(<[u8; 32]>::try_from(key.as_ref()).ok()?);
            if found.as_ref().is_some_and(|other| **other != *key) {
                return None;
            }
            found = Some(key);
        }
    }
    found
}

impl<'a> Decryptor<'a> {
    /// `size` is the size of the encrypted file and bounds the buffer; `verified` is set once the end of the
    /// message is authenticated. `None`: not a message for `key`, or not AES-256 with SEIPD v2.
    pub(super) fn new(
        source: Message<'a>,
        key: &SignedSecretKey,
        size: u64,
        verified: &'a AtomicBool,
    ) -> Option<Self> {
        let Message::Encrypted { esk, edata, .. } = &source else {
            return None;
        };
        let Edata::SymEncryptedProtectedData { reader } = edata else {
            return None;
        };
        let ProtectedDataConfig::Seipd(SymEncryptedProtectedDataConfig::V2 {
            sym_alg: SymmetricKeyAlgorithm::AES256,
            aead,
            chunk_size,
            salt,
        }) = reader.config()
        else {
            return None;
        };
        let (aead, chunk_size) = (*aead, *chunk_size);
        let session = session_key(esk, key)?;
        let (info, key, nonce) = derive(aead, chunk_size, salt, &*session)?;
        let chunk = usize::try_from(chunk_size.as_byte_size()).ok()?;
        let capacity = usize::try_from(size).map_or(chunk + 2 * TAG, |s| s.min(chunk + 2 * TAG));
        Some(Self {
            source,
            aead,
            key,
            nonce,
            info,
            chunk,
            buffer: BytesMut::with_capacity(capacity),
            capacity,
            position: 0,
            carry: None,
            index: 0,
            written: 0,
            state: State::Reading,
            verified,
        })
    }

    /// Fills `buffer` up to `chunk + 2 * TAG` bytes; fewer only at the end of the source.
    fn fill(&mut self) -> Result<()> {
        self.buffer.clear();
        self.position = 0;
        if let Some(carry) = self.carry.take() {
            self.buffer.extend_from_slice(&carry);
        }
        while self.buffer.len() < self.chunk + 2 * TAG {
            let available = match self.source.fill_buf() {
                Ok(available) => available,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if available.is_empty() {
                break;
            }
            let count = available
                .len()
                .min(self.chunk + 2 * TAG - self.buffer.len());
            if self.buffer.len() + count > self.capacity {
                return Err(damaged("file has grown"));
            }
            self.buffer.extend_from_slice(&available[..count]);
            self.source.consume(count);
        }
        Ok(())
    }

    /// Authenticates and decrypts `data` in place as the next chunk (or as the final tag).
    fn open(&mut self, info: &[u8], data: &mut BytesMut) -> Result<()> {
        let start = self.nonce.len() - 8;
        self.nonce[start..].copy_from_slice(&self.index.to_be_bytes());
        self.index += 1;
        self.aead
            .decrypt_in_place(
                &SymmetricKeyAlgorithm::AES256,
                &*self.key,
                &self.nonce,
                info,
                data,
            )
            .map_err(|_| damaged("authentication"))
    }

    fn open_buffer(&mut self) -> Result<()> {
        let info = self.info;
        let mut data = std::mem::take(&mut self.buffer);
        let result = self.open(&info, &mut data);
        self.written += data.len() as u64;
        self.buffer = data;
        result
    }

    fn next_chunk(&mut self) -> Result<()> {
        self.fill()?;
        let end = self
            .buffer
            .len()
            .checked_sub(TAG)
            .ok_or_else(|| Error::from(ErrorKind::UnexpectedEof))?;
        let mut last = [0u8; TAG];
        last.copy_from_slice(&self.buffer[end..]);
        self.buffer.truncate(end);
        if end == self.chunk + TAG {
            self.carry = Some(last);
            return self.open_buffer();
        }
        if end > 0 {
            self.open_buffer()?;
        }
        // The final tag covers the total length.
        let mut info = [0u8; 13];
        info[..5].copy_from_slice(&self.info);
        info[5..].copy_from_slice(&self.written.to_be_bytes());
        self.open(&info, &mut BytesMut::from(&last[..]))?;
        self.state = State::Done;
        self.verified.store(true, Ordering::SeqCst);
        Ok(())
    }
}

type Derived = ([u8; 5], Zeroizing<[u8; 32]>, Zeroizing<Vec<u8>>);

/// Associated data, message key and nonce (last eight bytes: chunk index).
fn derive(aead: AeadAlgorithm, chunk: ChunkSize, salt: &[u8], session: &[u8]) -> Option<Derived> {
    let info = [
        0xD2, // packet tag 18
        2,    // version
        SymmetricKeyAlgorithm::AES256.into(),
        aead.into(),
        chunk.into(),
    ];
    let mut okm = Zeroizing::new([0u8; 32 + 8]);
    let mut nonce = Zeroizing::new(vec![0u8; aead.nonce_size()?]);
    let prefix = nonce.len().checked_sub(8)?;
    let okm = okm.get_mut(..32 + prefix)?;
    Hkdf::<Sha256>::new(Some(salt), session)
        .expand(&info, okm)
        .ok()?;
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&okm[..32]);
    nonce[..prefix].copy_from_slice(&okm[32..]);
    Some((info, key, nonce))
}

impl BufRead for Decryptor<'_> {
    fn fill_buf(&mut self) -> Result<&[u8]> {
        while self.position == self.buffer.len() && self.state == State::Reading {
            if let Err(error) = self.next_chunk() {
                self.state = State::Failed;
                self.buffer.clear();
                self.position = 0;
                return Err(error);
            }
        }
        if self.state == State::Failed {
            return Err(damaged("already failed"));
        }
        Ok(&self.buffer[self.position..])
    }

    fn consume(&mut self, count: usize) {
        self.position = (self.position + count).min(self.buffer.len());
    }
}

impl Read for Decryptor<'_> {
    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        let count = self.fill_buf()?.read(out)?;
        self.consume(count);
        Ok(count)
    }
}
