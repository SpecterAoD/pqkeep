//! DE: Ohne Speichersperre wird die Secret-Verarbeitung verweigert.
//! Eigene Testdatei, da die Grenze den ganzen Testprozess betrifft (nur Linux).
//! EN: Secret processing is refused when memory locking is unavailable.
//! Own test file because the limit affects the whole test process (Linux only).

// DE: Tests dürfen unwrap/expect nutzen (auch in Hilfsfunktionen); Produktionscode nicht.
// EN: Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "common/allocator.rs"]
mod allocator;

#[test]
fn locking_failure_refuses_secret_processing() {
    use pqkeep::crypto::{SecretBytes, aead};
    use pqkeep::hardening::memlock;
    use pqkeep::security::{CheckError, Passphrase, StrongPassphrase};
    use rustix::process::{Resource, Rlimit, setrlimit};

    let strong = "Bm7#qLx2!Vp9$Kd4Rw8&Zt3?Hy6";
    let ready = Passphrase::new(strong).unwrap();
    assert!(StrongPassphrase::try_from(Passphrase::new(strong).unwrap()).is_ok());

    let zero = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Memlock, zero).unwrap();

    let before = memlock::stats();
    assert!(matches!(
        SecretBytes::new(vec![1u8; 4096]),
        Err(memlock::LockError)
    ));
    assert!(memlock::stats().failed_attempts > before.failed_attempts);
    assert!(matches!(
        aead::generate_key(),
        Err(pqkeep::Error::MemoryLock)
    ));
    assert!(matches!(
        Passphrase::new("fixture"),
        Err(pqkeep::Error::MemoryLock)
    ));
    // A check that could not run must not look like a weak passphrase.
    assert_eq!(
        StrongPassphrase::try_from(ready).err(),
        Some(CheckError::Failed(pqkeep::Error::MemoryLock))
    );
    assert!(matches!(
        aead::seal(&[0; 32], b"synthetic", b""),
        Err(pqkeep::Error::MemoryLock)
    ));
}
