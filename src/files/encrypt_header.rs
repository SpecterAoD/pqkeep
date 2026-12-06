//! DE: Ohne v4-Merkmal: v1 für unsignierte Datei-/Ordnerausgabe mit einem Zugang ohne Faktor,
//! v2 für unsignierte Ausgabe mit Faktor oder mehreren Zugängen, v3 für sichtbare Signatur.
//! Ströme, PAD, ANON und verborgene Absender wählen v4.
//! EN: Without a v4 feature: v1 for unsigned file/directory output with one factorless slot,
//! v2 for unsigned output with a factor or multiple slots, v3 for visible signing.
//! Streams, PAD, ANON and hidden senders select v4.

use super::encrypt_v2;
use super::format::{Content, FileHeader, HeaderMode};
use super::{EncryptOptions, PassphraseAccess, Protection};
use crate::crypto::kdf::{KdfParams, SALT_LEN};
use crate::crypto::stream::PREFIX_LEN;
use crate::crypto::wrap::{self, Wrapped};
use crate::crypto::{KeyAlgorithm, SecretBytes, rng};
use crate::envelope::{KEY_ID_LEN, PublicKeyFile};
use crate::security::StrongPassphrase;
use crate::{Error, Result};

/// DE: Kodierter Header und Strom-AAD nach den Formatregeln dieses Moduls.
/// EN: Encoded header and stream AAD using this module's format rules.
pub(super) fn build(
    content: Content,
    prefix: [u8; PREFIX_LEN],
    protection: &Protection<'_>,
    file_key: &SecretBytes,
    (signer, options): (Option<&[u8]>, EncryptOptions),
) -> Result<(Vec<u8>, Vec<u8>)> {
    // DE: Verborgener Absender: kein Absenderblock im Header (#316). EN: Hidden sender: no header block.
    let signer = if options.hide_sender { None } else { signer };
    let needs_v4 =
        options.pad || options.anonymous || options.hide_sender || content == Content::Stream;
    if signer.is_some() || needs_v4 {
        // DE: Eine sichtbare Signatur wählt v3, sofern kein v4-Merkmal vorliegt.
        // EN: Visible signing selects v3 unless a v4 feature is present.
        let header = v3_header(content, prefix, protection, file_key, (signer, options))?;
        return Ok((header.encode()?, header.stream_aad()?));
    }
    let v1 = match protection {
        Protection::Passphrase { passphrase, params }
        | Protection::Slots {
            passphrase:
                Some(PassphraseAccess {
                    passphrase,
                    params,
                    factor: None,
                }),
            recipients: [],
        } => passphrase_header(content, prefix, passphrase, params, file_key)?,
        Protection::Recipient(key)
        | Protection::Slots {
            passphrase: None,
            recipients: [key],
        } => recipient_header(content, prefix, key, file_key)?,
        Protection::Slots {
            passphrase,
            recipients,
        } => {
            let header = encrypt_v2::build(
                content,
                prefix,
                passphrase.as_ref(),
                recipients,
                file_key,
                (signer, EncryptOptions::default()),
            )?;
            return Ok((header.encode()?, header.stream_aad()?));
        }
    };
    Ok((v1.encode(), v1.stream_aad()))
}

/// DE: v3/v4-Header mit Zugängen wie v2. EN: v3/v4 header with slots as in v2.
fn v3_header(
    content: Content,
    prefix: [u8; PREFIX_LEN],
    protection: &Protection<'_>,
    file_key: &SecretBytes,
    signer: (Option<&[u8]>, EncryptOptions),
) -> Result<super::HeaderV2> {
    match protection {
        Protection::Passphrase { passphrase, params } => {
            let access = PassphraseAccess {
                passphrase,
                params: *params,
                factor: None,
            };
            encrypt_v2::build(content, prefix, Some(&access), &[], file_key, signer)
        }
        Protection::Recipient(key) => {
            encrypt_v2::build(content, prefix, None, &[*key], file_key, signer)
        }
        Protection::Slots {
            passphrase,
            recipients,
        } => encrypt_v2::build(
            content,
            prefix,
            passphrase.as_ref(),
            recipients,
            file_key,
            signer,
        ),
    }
}

fn placeholder() -> Wrapped {
    Wrapped {
        nonce: [0; 12],
        ciphertext: Vec::new(),
    }
}

fn passphrase_header(
    content: Content,
    prefix: [u8; PREFIX_LEN],
    passphrase: &StrongPassphrase,
    params: &KdfParams,
    file_key: &SecretBytes,
) -> Result<FileHeader> {
    let salt = rng::array::<SALT_LEN>()?.to_vec();
    let mut header = FileHeader {
        content,
        prefix,
        mode: HeaderMode::Passphrase {
            params: *params,
            salt: salt.clone(),
        },
        wrapped: placeholder(),
    };
    let aad = header.wrap_aad();
    header.wrapped =
        wrap::wrap_with_passphrase(passphrase, params, &salt, file_key.expose(), &aad)?;
    Ok(header)
}

fn recipient_header(
    content: Content,
    prefix: [u8; PREFIX_LEN],
    key: &PublicKeyFile,
    file_key: &SecretBytes,
) -> Result<FileHeader> {
    let KeyAlgorithm::Kem(algorithm) = key.algorithm() else {
        return Err(Error::InvalidInput { field: "recipient" });
    };
    let recipient_id: [u8; KEY_ID_LEN] = key
        .key_id()
        .try_into()
        .map_err(|_| Error::InvalidInput { field: "recipient" })?;
    let mut header = FileHeader {
        content,
        prefix,
        mode: HeaderMode::Recipient {
            algorithm,
            recipient_id,
            kem_ciphertext: Vec::new(),
        },
        wrapped: placeholder(),
    };
    // DE: AAD ohne KEM-Chiffrat; dieses ist über HKDF (Salt) gebunden.
    // EN: AAD without the KEM ciphertext; it is bound via HKDF (salt).
    let aad = header.wrap_aad();
    let r = wrap::wrap_for_recipient(
        algorithm,
        key.public_key(),
        &recipient_id,
        file_key.expose(),
        &aad,
    )?;
    header.mode = HeaderMode::Recipient {
        algorithm,
        recipient_id,
        kem_ciphertext: r.kem_ciphertext,
    };
    header.wrapped = r.wrapped;
    Ok(header)
}
