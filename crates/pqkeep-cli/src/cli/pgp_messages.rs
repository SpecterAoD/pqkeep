//! DE: Meldungen zu Ablauf und Widerruf von `OpenPGP`-Schlüsseln (#499).
//! EN: Messages for expiry and revocation of `OpenPGP` keys (#499).

/// DE/EN: Felder, bei denen `verify` „Signatur ungültig“ meldet / fields that mean "signature invalid".
pub(super) fn invalid_signature(field: &str) -> bool {
    matches!(
        field,
        "signer_expired" | "signer_revoked" | "signature_expired" | "signature_time"
    )
}

pub(super) fn message(field: &str) -> Option<&'static str> {
    Some(match field {
        "certificate_expired" => {
            "Das Zertifikat eines Empfängers ist abgelaufen – nichts geschrieben; bitte ein aktuelles Zertifikat besorgen / a recipient's certificate has expired – nothing written; please obtain a current certificate"
        }
        "certificate_revoked" => {
            "Das Zertifikat eines Empfängers ist widerrufen – nichts geschrieben; bitte ein aktuelles Zertifikat besorgen / a recipient's certificate is revoked – nothing written; please obtain a current certificate"
        }
        "certificate_time" => {
            "Das Zertifikat eines Empfängers gilt laut Zeitstempel erst später – nichts geschrieben; bitte Systemzeit und Zertifikat prüfen / a recipient's certificate only becomes valid later according to its timestamp – nothing written; please check the system time and the certificate"
        }
        "signer_expired" => {
            "Der Schlüssel des Unterzeichners ist abgelaufen – Signatur ungültig / the signer's key has expired – signature invalid"
        }
        "signer_revoked" => {
            "Der Schlüssel des Unterzeichners ist widerrufen – Signatur ungültig / the signer's key is revoked – signature invalid"
        }
        "signature_expired" => "Die Signatur ist abgelaufen / the signature has expired",
        "signature_time" => {
            "Der Zeitpunkt der Signatur passt nicht zum Schlüssel oder zur Systemzeit – Signatur ungültig / the signature time does not fit the key or the system time – signature invalid"
        }
        _ => return None,
    })
}
