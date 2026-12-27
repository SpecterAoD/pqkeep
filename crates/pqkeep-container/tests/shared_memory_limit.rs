//! Several threads share the lock limit of the process (#153): a call that no longer fits is refused with an error,
//! and its budget is free again afterwards. Own test program, because the limit applies to the whole process.

// Tests may use unwrap/expect (also in helpers); production code may not.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Barrier;

use nix::sys::resource::{Resource, getrlimit, setrlimit};
use pqkeep_container::Error;
use pqkeep_container::passphrase::NewPassphrase;

const THREADS: usize = 4;
/// Room for one derivation with 64 MiB, not for two.
const LIMIT: u64 = 100 * 1024 * 1024;
const ROUNDS: usize = 50;

#[test]
fn parallel_derivations_beyond_the_limit_are_refused_and_free_their_memory() {
    let (file, pass) = common::key_file();
    let (_, hard) = getrlimit(Resource::RLIMIT_MEMLOCK).unwrap();
    setrlimit(Resource::RLIMIT_MEMLOCK, LIMIT, hard).unwrap();
    let unlock = || file.unlock(pass.passphrase()).map(|_| ());
    assert_eq!(unlock(), Ok(()), "control: one derivation fits");

    let mut refused = 0;
    for _ in 0..ROUNDS {
        let start = Barrier::new(THREADS);
        let results: Vec<_> = std::thread::scope(|threads| {
            let calls: Vec<_> = (0..THREADS)
                .map(|_| {
                    threads.spawn(|| {
                        start.wait();
                        unlock()
                    })
                })
                .collect();
            calls.into_iter().map(|c| c.join().unwrap()).collect()
        });
        for result in results {
            assert!(
                matches!(result, Ok(()) | Err(Error::MemoryLock)),
                "{result:?}"
            );
            refused += usize::from(result.is_err());
        }
        assert_eq!(unlock(), Ok(()), "the memory is free again");
        if refused > 0 {
            break;
        }
    }
    assert!(refused > 0, "the threads never exceeded the limit together");
}
