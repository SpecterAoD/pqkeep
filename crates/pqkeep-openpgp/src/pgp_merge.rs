//! Adds a revocation to a certificate (#659). Only public data.

use std::io::Write;
use std::path::Path;

use pgp::types::KeyDetails;

use super::pgp_cert::{ARMOR, MAX_SMALL, hex, load_certificate, rpgp};
use pqkeep_container::io::TempOutput;
use pqkeep_container::{Error, Result};

/// Writes `certificate` with the revocations of the whole key from `revocation` to `target` (ASCII armor) and returns the
/// fingerprint. `revocation` is a file from [`crate::pgp_revoke`] or a revoked certificate of the same key.
///
/// Only revocations made by the key itself count; the result contains no others. The input files do not change.
///
/// # Errors
/// One of the files is not a valid certificate, `revocation` belongs to another key (`revocation_key`) or contains no
/// valid revocation (`revocation_missing`), result over 1 MiB, target exists.
pub fn pgp_add_revocation(certificate: &Path, revocation: &Path, target: &Path) -> Result<String> {
    let mut merged = load_certificate(certificate)?;
    let revoked = load_certificate(revocation)?;
    if merged.primary_key != revoked.primary_key {
        return Err(Error::InvalidInput {
            field: "revocation_key",
        });
    }
    let added = revoked.details.revocation_signatures;
    if added.is_empty() {
        return Err(Error::InvalidInput {
            field: "revocation_missing",
        });
    }
    let revocations = &mut merged.details.revocation_signatures;
    for revocation in added {
        if !revocations.contains(&revocation) {
            revocations.push(revocation);
        }
    }
    let armored = merged.to_armored_string(ARMOR).map_err(rpgp)?;
    if armored.len() as u64 > MAX_SMALL {
        return Err(Error::InvalidInput { field: "openpgp" });
    }
    let (output, mut file) = TempOutput::file(target)?;
    file.write_all(armored.as_bytes())?;
    file.sync_all()?;
    output.publish()?;
    Ok(hex(merged.primary_key.fingerprint().as_bytes()))
}
