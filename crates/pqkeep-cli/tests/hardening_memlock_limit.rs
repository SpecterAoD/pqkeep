//! Secret processing is refused when memory locking is unavailable.
//! Own test file because the limit affects the whole test process (Linux only).

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../secretrun/tests/common/allocator.rs"]
mod allocator;

#[test]
fn locking_failure_refuses_secret_processing() {
    use pqkeep_cli::crypto::{SecretBytes, aead, rng};
    use pqkeep_cli::passphrase::Passphrase;
    use pqkeep_cli::security::{CheckError, StrongPassphrase, generator};
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    use secretrun::LockError;

    let key = rng::secret(aead::KEY_LEN).unwrap();
    let strong = generator::generate(&generator::Options::default()).unwrap();
    let text = strong.as_ref().expose_str();
    let allowed = getrlimit(Resource::Memlock);
    let blocked = Rlimit {
        current: Some(0),
        maximum: allowed.maximum,
    };
    setrlimit(Resource::Memlock, blocked).unwrap();

    // test-secret: pattern: one byte, the call must fail before it is used
    assert!(matches!(SecretBytes::from_slice(&[1]), Err(LockError)));
    assert!(matches!(
        rng::secret(aead::KEY_LEN),
        Err(pqkeep_cli::Error::MemoryLock)
    ));
    assert!(matches!(
        Passphrase::new(text),
        Err(pqkeep_cli::Error::MemoryLock)
    ));
    assert!(matches!(
        aead::seal(&key, b"synthetic", b""),
        Err(pqkeep_cli::Error::MemoryLock)
    ));

    // A check that could not run must not look like a weak passphrase.
    setrlimit(Resource::Memlock, allowed).unwrap();
    let accepted = Passphrase::new(text).unwrap();
    setrlimit(Resource::Memlock, blocked).unwrap();
    assert_eq!(
        StrongPassphrase::try_from(accepted).err(),
        Some(CheckError::Failed(pqkeep_cli::Error::MemoryLock))
    );
}
