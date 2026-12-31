//! Messages for expiry and revocation of `OpenPGP` keys (#499).

/// `pgp decrypt` found a signature inside the message (#619).
pub(super) const UNVERIFIED: &str = "the message contains a signature that PQKeep did not verify – the sender is not confirmed; see --verify-with";

/// Fields that mean "signature invalid".
pub(super) fn invalid_signature(field: &str) -> bool {
    matches!(
        field,
        "signer_expired"
            | "signer_revoked"
            | "signature_expired"
            | "signature_time"
            | "signature_missing"
            | "too_many_signatures"
            | "not_intended_recipient"
            | "signature_for_message"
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
        "valid_days" => {
            "the certificate must be valid for 1–730 days and end after the creation of the key – nothing written; please check the system time"
        }
        "revocation_time" => {
            "the system time is before the creation of the key – nothing written; please check the system time"
        }
        "revocation_key" => {
            "the revocation belongs to a different key than the certificate – nothing written"
        }
        "revocation_missing" => {
            "the file contains no revocation of the whole key made by the key itself – nothing written"
        }
        "signer_expired" => "the signer's key has expired – signature invalid",
        "signer_revoked" => "the signer's key is revoked – signature invalid",
        "signature_expired" => "the signature has expired",
        "signature_time" => {
            "the signature time does not fit the key or the system time – signature invalid"
        }
        "signature_missing" => "the message contains no signature – nothing written",
        "too_many_signatures" => {
            "there are too many signatures to check (limit: 16) – signature invalid"
        }
        "not_intended_recipient" => {
            "the signature is intended for other recipients, not for this key – nothing written"
        }
        "signature_for_message" => {
            "the signature belongs in a message encrypted to its recipients and does not count separately – signature invalid"
        }
        _ => return None,
    })
}
