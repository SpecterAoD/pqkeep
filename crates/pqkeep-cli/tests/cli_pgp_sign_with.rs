//! `pgp encrypt --sign-with` (#619): options, exit codes and no output if it cannot sign. Signatures:
//! `pqkeep-openpgp/tests/pgp_sign_encrypt.rs` and `scripts/pgp_interop_sq.py`.
#![allow(clippy::unwrap_used)]

mod common;

use pqkeep_cli::envelope::{self, KeyFile, Overwrite};

#[test]
fn the_message_is_signed_with_the_option_or_not_written() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    let save = |key: &KeyFile, name: &str| envelope::save(key, &path(name), Overwrite::No).unwrap();
    let (key, pass) = common::key_file(pqkeep_cli::PGP_HYBRID);
    let (age, age_pass) = common::key_file(pqkeep_cli::AGE_HYBRID);
    save(&key, "key.json");
    save(&age, "age.json");
    let line = |pass: &str| format!("{pass}\n");
    let input = line(pass.as_ref().expose_str());
    let run = |args: &str, input: &str| {
        let args: Vec<&str> = ["pgp"].into_iter().chain(args.split(' ')).collect();
        common::pqkeep(&args, input, dir.path())
    };
    std::fs::write(path("source"), b"text").unwrap();
    let export = "export -k key.json -o cert --passphrase-stdin";
    assert_eq!(run(export, &input).0, 0);
    let files = ["age.json", "cert", "key.json", "source"];

    let encrypt = "encrypt source -r cert -o message";
    let signed = format!("{encrypt} --sign-with key.json --passphrase-stdin");
    let wrong = line(common::random_passphrase().as_ref().expose_str());
    let age_input = line(age_pass.as_ref().expose_str());
    let age_key = format!("{encrypt} --sign-with age.json --passphrase-stdin");
    let no_key = format!("{encrypt} --passphrase-stdin");
    let no_input = format!("--batch {encrypt} --sign-with key.json");
    for (args, input, expected) in [
        (&signed, &wrong, 3),
        (&age_key, &age_input, 1),
        (&no_key, &input, 2),
        (&no_input, &input, 2),
    ] {
        let (code, _, err) = run(args, input);
        assert_eq!(code, expected, "{args}: {err}");
        assert_eq!(common::dir_names(dir.path()), files, "{args}");
    }

    let verify = "decrypt message -k key.json --passphrase-stdin -o out --verify-with cert";
    let (code, _, err) = run(&signed, &input);
    assert_eq!(code, 0, "{err}");
    let (code, out, err) = run(verify, &input);
    assert_eq!((code, out.contains("[VERIFIED]")), (0, true), "{err}");
    assert_eq!(std::fs::read(path("out")).unwrap(), b"text");

    // Without the option: no passphrase needed, no signature.
    std::fs::remove_file(path("message")).unwrap();
    std::fs::remove_file(path("out")).unwrap();
    assert_eq!(run(encrypt, "").0, 0);
    let (code, _, err) = run(verify, &input);
    assert_eq!(code, 7, "{err}");
    assert!(err.contains("contains no signature"), "{err}");
}
