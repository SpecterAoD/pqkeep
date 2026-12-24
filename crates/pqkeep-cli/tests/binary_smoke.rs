//! Smoke test: the binary starts; `--version` prints the version, without
//! arguments the help appears with exit code 2.

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

#[test]
fn version_and_no_args() {
    let dir = std::env::temp_dir();
    let (code, out, _) = common::pqkeep(&["--version"], "", &dir);
    assert_eq!(code, 0);
    assert!(out.contains(env!("CARGO_PKG_VERSION")));
    let (code, _, err) = common::pqkeep(&["--lang", "en"], "", &dir);
    assert_eq!(code, 2);
    assert!(err.contains("passphrase"));
}
