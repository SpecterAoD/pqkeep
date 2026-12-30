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

/// `pgp verify` with several signatures in the file (#648).
#[test]
fn one_valid_signature_of_several_is_enough_up_to_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let (key, pass) = common::key_file(pqkeep_cli::PGP_HYBRID);
    envelope::save(&key, &dir.path().join("key.json"), Overwrite::No).unwrap();
    let input = format!("{}\n", pass.as_ref().expose_str());
    let sign = |text: &str, name: &str| {
        std::fs::write(dir.path().join("source"), text).unwrap();
        let args = format!("sign source -k key.json -o {name} --passphrase-stdin");
        assert_eq!(pgp(&args, &input, dir.path()).0, 0);
        let armored = std::fs::read(dir.path().join(name)).unwrap();
        pqkeep_cli::openpgp::dearmor(&armored).unwrap()
    };
    let export = "export -k key.json -o cert --passphrase-stdin";
    assert_eq!(pgp(export, &input, dir.path()).0, 0);
    let (wrong, valid) = (sign("other", "wrong.sig"), sign("text", "valid.sig"));
    let verify = |signatures: &[u8]| {
        std::fs::write(dir.path().join("all.sig"), signatures).unwrap();
        pgp("verify source -s all.sig -c cert", "", dir.path())
    };

    let (code, out, err) = verify(&[wrong.repeat(15), valid.clone()].concat());
    assert_eq!((code, out.contains("[VERIFIED]")), (0, true), "{err}");
    let (code, out, err) = verify(&[wrong.repeat(16), valid].concat());
    assert_eq!((code, out.contains("[VERIFIED]")), (7, false), "{err}");
    assert!(err.contains("too many signatures"), "{err}");
    let (code, _, err) = verify(&wrong);
    assert_eq!(code, 7, "{err}");
    assert!(err.contains("signature invalid"), "{err}");
}
