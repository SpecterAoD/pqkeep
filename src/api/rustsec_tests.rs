//! DE: #435: API-Anfragen sind von RUSTSEC-2026-0650 nicht betroffen – sie werden in typisierte
//! Strukturen mit `deny_unknown_fields` gelesen; der präparierte Schlüssel scheitert sofort, ohne
//! Absturz (geprüft in einem Kindprozess).
//! EN: #435: API requests are not affected by RUSTSEC-2026-0650 – they are read into typed
//! structures with `deny_unknown_fields`; the crafted key fails at once without a crash (checked
//! in a child process).
#![allow(clippy::unwrap_used)]
use super::handlers::{ApiError, ValidateRequest};
use super::locked_json::decode;
use std::process::Command;

const CHILD: &str = "PQKEEP_API_RUSTSEC_2026_0650_CHILD";

fn payload(layers: usize) -> String {
    let mut nested = "1".to_string();
    for _ in 0..layers {
        let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    nested
}

#[test]
fn rustsec_2026_0650_crafted_api_request_is_rejected_without_crash() {
    if std::env::var_os(CHILD).is_some() {
        let crafted = payload(400);
        // DE: Positivkontrolle gleicher Größe: eine gültige Anfrage wird gelesen (Puffer, Sperre).
        // EN: Positive control of the same size: a valid request is read (buffer, lock).
        // DE: Passphrase zur Laufzeit erzeugt (Testregel). EN: Passphrase generated at runtime.
        let pass = crate::envelope::hex_encode(&crate::crypto::rng::array::<16>().unwrap());
        let mut valid = format!(r#"{{"passphrase":"{pass}"}}"#);
        valid.push_str(&" ".repeat(crafted.len() - valid.len()));
        assert!(
            decode::<ValidateRequest>(valid.as_bytes()).is_ok(),
            "control"
        );
        // DE: Abgelehnt vom Parser, nicht durch einen Messfehler. EN: Rejected by the parser.
        assert!(matches!(
            decode::<ValidateRequest>(crafted.as_bytes()),
            Err(ApiError::BadRequest)
        ));
        return;
    }
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "api::rustsec_tests::rustsec_2026_0650_crafted_api_request_is_rejected_without_crash",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out.status);
    assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
}
