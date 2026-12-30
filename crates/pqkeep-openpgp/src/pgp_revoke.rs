//! Revocation of the own `OpenPGP` key (#650): the primary key and a Key Revocation signature, the v6 revocation
//! certificate of RFC 9580 (10.1.2).

use std::io::Write;
use std::path::Path;

use pgp::composed::{SignedKeyDetails, SignedPublicKey};
use pgp::errors::Result as PgpResult;
use pgp::packet::{RevocationCode, SecretKey, SignatureType, Subpacket, SubpacketData};
use pgp::types::{Password, Timestamp};
use secretrun::Public;

use super::pgp_cert::ARMOR;
use super::pgp_io::pgp_key;
use super::pgp_selfsign::signature_config;
use super::pgp_signer::HedgedSigner;
use super::pgp_validity::SKEW;
use pqkeep_container::crypto::guarded::{CRYPTO, OK, io, protected};
use pqkeep_container::envelope::UnlockedKey;
use pqkeep_container::io::TempOutput;
use pqkeep_container::{Error, Result};

/// Why a key is revoked; decides what happens to signatures made before (RFC 9580, 5.2.3.31).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationReason {
    /// Someone else has or may have the key: all signatures become invalid, older ones too.
    Compromised,
    /// Replaced by a new key: signatures made before the revocation stay valid.
    Superseded,
    /// No longer used: signatures made before the revocation stay valid.
    Retired,
}

/// Time of the revocation. One from before the creation of the key could be ignored by others.
fn now_after(created: u32) -> Result<Timestamp> {
    let now = Timestamp::now();
    if u64::from(now.as_secs()) + SKEW < u64::from(created) {
        return Err(Error::InvalidInput {
            field: "revocation_time",
        });
    }
    Ok(now)
}

/// Writes a revocation certificate (ASCII armor) for the key in the container, dated now. It takes effect for everyone
/// who receives it and cannot be undone; the key file does not change.
///
/// # Errors
/// Wrong key type, system time before `created` (`revocation_time`), target exists, memory lock.
pub fn pgp_revoke(
    key: &UnlockedKey,
    created: u32,
    reason: RevocationReason,
    target: &Path,
) -> Result<()> {
    let secret = pgp_key(key)?;
    let now = now_after(created)?;
    let (output, mut file) = TempOutput::file(target)?;
    protected(
        (secret, Public((&mut file, created, reason, now))),
        |(secret, Public((file, created, reason, now)))| {
            let signed = crate::pgp_key::signed_key(secret.expose(), created, "pqkeep", None);
            let Ok(signed) = signed else {
                return CRYPTO;
            };
            let armored = revocation_certificate(&signed.primary_key, reason, now)
                .and_then(|certificate| certificate.to_armored_string(ARMOR));
            let Ok(armored) = armored else { return CRYPTO };
            match file
                .write_all(armored.as_bytes())
                .and_then(|()| file.sync_all())
            {
                Ok(()) => OK,
                Err(error) => io(&error),
            }
        },
        Error::Crypto,
    )?;
    output.publish()
}

/// Time and issuer are added by `signature_config`. The RFC names no critical bit for the reason; an implementation that
/// does not know it must still see the revocation. Only called inside `guarded::run`.
pub(super) fn revocation_certificate(
    primary: &SecretKey,
    reason: RevocationReason,
    now: Timestamp,
) -> PgpResult<SignedPublicKey> {
    let code = match reason {
        RevocationReason::Compromised => RevocationCode::KeyCompromised,
        RevocationReason::Superseded => RevocationCode::KeySuperseded,
        RevocationReason::Retired => RevocationCode::KeyRetired,
    };
    let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
    let reason = SubpacketData::RevocationReason(code, Vec::new().into());
    let properties = vec![Subpacket::regular(reason)?];
    let typ = SignatureType::KeyRevocation;
    let public = primary.public_key();
    let revocation = signature_config(&mut rng, primary, typ, now, properties)?.sign_key(
        &HedgedSigner(primary),
        &Password::empty(),
        public,
    )?;
    let details = SignedKeyDetails::new(vec![revocation], vec![], vec![], vec![]);
    Ok(SignedPublicKey::new(public.clone(), details, vec![]))
}
