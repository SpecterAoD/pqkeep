//! DE: Upstream-Regressionstests des gepatchten `vendor/serde_json` (dort `autotests = false`), damit
//! sie im PQKeep-Testlauf laufen (#436). Bei einem Versionswechsel den Pfad mitziehen.
//! EN: Upstream regression tests of the patched `vendor/serde_json` (`autotests = false` there), so
//! they run in PQKeep's test run (#436). Update the path when the version changes.
#![allow(clippy::unwrap_used)]

#[path = "../../../vendor/serde_json-1.0.157/tests/regression/issue1364.rs"]
mod issue1364;
