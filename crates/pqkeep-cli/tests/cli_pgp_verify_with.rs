//! `pgp decrypt --verify-with` (#619): exit codes, messages and no output without a valid signature. Signed messages:
//! `pqkeep-openpgp/tests/pgp_signed_message.rs` and `scripts/pgp_interop_sq.py`.
#![allow(clippy::unwrap_used)]

mod common;

use std::path::Path;

use pqkeep_cli::envelope::{self, Overwrite};

/// Runs `pgp` with `args`, which are separated by spaces.
fn pgp(args: &str, input: &str, dir: &Path) -> (i32, String, String) {
    let args: Vec<&str> = ["pgp"].into_iter().chain(args.split(' ')).collect();
    common::pqkeep(&args, input, dir)
}

#[test]
fn an_unsigned_message_is_only_written_without_the_option() {
    let dir = tempfile::tempdir().unwrap();
    let (key, pass) = common::key_file(pqkeep_cli::PGP_HYBRID);
    envelope::save(&key, &dir.path().join("key.json"), Overwrite::No).unwrap();
    let input = format!("{}\n", pass.as_ref().expose_str());
    let run = |args: &str| pgp(args, &input, dir.path());
    std::fs::write(dir.path().join("source"), b"text").unwrap();
    assert_eq!(run("export -k key.json -o cert --passphrase-stdin").0, 0);
    assert_eq!(run("encrypt source -r cert -o message").0, 0);

    let decrypt = "decrypt message -k key.json --passphrase-stdin";
    let (code, out, err) = run(&format!("{decrypt} -o out --verify-with cert"));
    assert_eq!(code, 7, "{err}");
    assert!(
        err.contains("the message contains no signature – nothing written"),
        "{err}"
    );
    assert!(!out.contains("VERIFIED"), "{out}");
    let files = ["cert", "key.json", "message", "source"];
    assert_eq!(common::dir_names(dir.path()), files);

    // The certificate is read before anything is written; the content never goes to standard output.
    let (code, _, err) = run(&format!("{decrypt} -o out --verify-with source"));
    assert_eq!(code, 1, "{err}");
    let (code, out, _) = run(&format!("{decrypt} -o /dev/stdout --verify-with cert"));
    assert_ne!(code, 0);
    assert!(!out.contains("text"), "{out}");
    assert_eq!(common::dir_names(dir.path()), files);

    let (code, out, err) = run(&format!("{decrypt} -o out"));
    assert_eq!((code, out.contains("VERIFIED")), (0, false), "{err}");
    assert_eq!(std::fs::read(dir.path().join("out")).unwrap(), b"text");
}
