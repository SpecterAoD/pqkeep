//! Messages for expiry and revocation of `OpenPGP` keys (#499).

/// `pgp decrypt` found a signature inside the message (#619).
pub(super) const UNVERIFIED: &str =
    "the message contains a signature that PQKeep did not verify – the sender is not confirmed";

/// Fields that mean "signature invalid".
pub(super) fn invalid_signature(field: &str) -> bool {
    matches!(
        field,
        "signer_expired" | "signer_revoked" | "signature_expired" | "signature_time"
    )
}

pub(super) fn message(field: &str) -> Option<&'static str> {
    Some(match field {
        "certificate_expired" => {
            "a recipient's certificate has expired – nothing written; please obtain a current certificate"
        }
        "certificate_revoked" => {
            "a recipient's certificate is revoked – nothing written; please obtain a current certificate"
        }
        "certificate_time" => {
            "a recipient's certificate only becomes valid later according to its timestamp – nothing written; please check the system time and the certificate"
        }
        "signer_expired" => "the signer's key has expired – signature invalid",
        "signer_revoked" => "the signer's key is revoked – signature invalid",
        "signature_expired" => "the signature has expired",
        "signature_time" => {
            "the signature time does not fit the key or the system time – signature invalid"
        }
        _ => return None,
    })
}
