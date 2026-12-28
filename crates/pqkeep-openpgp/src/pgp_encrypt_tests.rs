//! Failure while signing inside the message (#619).
#![allow(clippy::unwrap_used)]

use super::*;

/// rPGP signs at the end, after the data was written: the failure must not look like success.
#[test]
fn a_signature_that_fails_at_the_end_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let mut signer = crate::pgp_fixture::key();
    let public = signer.to_public_key();
    let recipients = [(encryption_subkey(&public).unwrap(), public.fingerprint())];
    let source = dir.path().join("source");
    std::fs::write(&source, b"text").unwrap();
    let encrypt = |signer: &SignedSecretKey, name: &str| {
        let (_output, mut file) = TempOutput::file(&dir.path().join(name)).unwrap();
        let source = File::open(&source).unwrap();
        encrypt_inner(&source, &mut file, &recipients, Some(signer))
    };
    assert_eq!(encrypt(&signer, "control").0, OK.0);
    // Locked with a password that `encrypt_inner` does not have.
    let mut rng = rand::rand_core::UnwrapErr(rand::rngs::SysRng);
    let password = Password::from(format!("{:?}", public.fingerprint()));
    signer
        .primary_key
        .set_password(&mut rng, &password)
        .unwrap();
    assert_ne!(encrypt(&signer, "failed").0, OK.0);
    // Without `publish` nothing remains, not even a temporary file.
    let names = std::fs::read_dir(dir.path()).unwrap().count();
    assert_eq!(names, 1);
}
