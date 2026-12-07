//! DE: #435: RUSTSEC-2026-0649/0650 im gepatchten `vendor/serde_json` (Feature `raw_value`, von
//! `axum` eingeschaltet). Beide Tests stellen die Meldungen nach; mit 1.0.157 bestehen sie.
//! EN: #435: RUSTSEC-2026-0649/0650 in the patched `vendor/serde_json` (feature `raw_value`,
//! enabled by `axum`). Both tests reproduce the advisories; with 1.0.157 they pass.
#![cfg(feature = "api")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Map, Value};
use std::process::Command;

const CHILD: &str = "PQKEEP_RUSTSEC_2026_0650_CHILD";

/// DE/EN: Eingabe aus RUSTSEC-2026-0650 / input from RUSTSEC-2026-0650.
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
fn rustsec_2026_0650_raw_value_token_keeps_the_depth_limit() {
    if std::env::var_os(CHILD).is_some() {
        // DE: Kind: darf scheitern, aber nicht abstürzen. EN: Child: may fail, must not crash.
        let _ = serde_json::from_str::<Value>(&payload(400));
        return;
    }
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "rustsec_2026_0650_raw_value_token_keeps_the_depth_limit",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "parser crashed: {:?}", out.status);
}

#[derive(Serialize)]
struct Envelope<'a> {
    role: &'a str,
    data: &'a RawValue,
}

#[test]
fn rustsec_2026_0649_raw_value_from_map_is_validated() {
    let input = r#"{"$serde_json::private::RawValue":"1,\"role\":\"admin\""}"#;
    let map: Map<String, Value> = serde_json::from_str(input).unwrap();
    let Ok(data) = <&RawValue>::deserialize(&map) else {
        return; // DE: Abgelehnt – korrekt. EN: Rejected – correct.
    };
    let out = serde_json::to_string(&Envelope { role: "user", data }).unwrap();
    let role = serde_json::from_str::<Value>(&out).map(|v| v["role"].clone());
    assert_ne!(
        role.ok(),
        Some(Value::from("admin")),
        "role injected: {out}"
    );
}

/// DE: Grundlage der Doku in `vendor/serde_json/src/raw.rs`: der reservierte Schlüssel wird in jeder
/// Tiefe abgelehnt, auch in Arrays (#436). EN: Basis of the documentation in `raw.rs`: the reserved
/// key is rejected at any depth, including inside arrays (#436).
#[test]
fn raw_value_reserved_key_is_rejected_at_any_depth() {
    for input in [
        r#"{"$serde_json::private::RawValue":"1"}"#,
        r#"{"outer":{"$serde_json::private::RawValue":"1"}}"#,
        r#"[{"$serde_json::private::RawValue":"1"}]"#,
    ] {
        assert!(serde_json::from_str::<&RawValue>(input).is_err(), "{input}");
    }
    // DE/EN: Positivkontrolle / positive control.
    assert!(serde_json::from_str::<&RawValue>(r#"{"outer":{"key":"1"}}"#).is_ok());
}
