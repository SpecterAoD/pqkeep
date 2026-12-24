//! DE: Ohne Speichersperre wird die Secret-Verarbeitung verweigert.
//! Eigene Testdatei, da die Grenze den ganzen Testprozess betrifft (nur Linux).
//! EN: Secret processing is refused when memory locking is unavailable.
//! Own test file because the limit affects the whole test process (Linux only).

// DE: Tests dürfen unwrap/expect nutzen (auch in Hilfsfunktionen); Produktionscode nicht.
// EN: Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../secretrun/tests/common/allocator.rs"]
mod allocator;

#[test]
fn locking_failure_refuses_secret_processing() {
    use pqkeep::crypto::{SecretBytes, aead, rng};
    use pqkeep::passphrase::{INPUT_LIMIT_CHARS, Passphrase};
    use pqkeep::security::{CheckError, StrongPassphrase};
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    use secretrun::memlock;

    let allowed = getrlimit(Resource::Memlock);
    let blocked = Rlimit {
        current: Some(0),
        maximum: allowed.maximum,
    };
    setrlimit(Resource::Memlock, blocked).unwrap();

    // Nothing is locked yet, otherwise a small secret could share a page that is already locked.
    let before = memlock::stats();
    assert_eq!(before.locked_pages, 0);
    assert!(matches!(
        SecretBytes::new(vec![1u8; 4096]),
        Err(memlock::LockError)
    ));
    assert!(memlock::stats().failed_attempts > before.failed_attempts);
    assert!(matches!(
        rng::secret(aead::KEY_LEN),
        Err(pqkeep::Error::MemoryLock)
    ));
    assert!(matches!(
        Passphrase::new("fixture"),
        Err(pqkeep::Error::MemoryLock)
    ));
    assert!(matches!(
        aead::seal(&[0; 32], b"synthetic", b""),
        Err(pqkeep::Error::MemoryLock)
    ));

    // A check that could not run must not look like a weak passphrase. The longest input takes 4 KiB, its
    // check 16 KiB more: with 4 KiB pages that cannot fit into the pages the passphrase keeps locked.
    setrlimit(Resource::Memlock, allowed).unwrap();
    let long = Passphrase::new(&"Bm7#".repeat(INPUT_LIMIT_CHARS / 4)).unwrap();
    setrlimit(Resource::Memlock, blocked).unwrap();
    assert_eq!(
        StrongPassphrase::try_from(long).err(),
        Some(CheckError::Failed(pqkeep::Error::MemoryLock))
    );
}
