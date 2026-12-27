//! Encryption sees only locked memory, and only its result leaves it.
#![allow(clippy::unwrap_used)]

use super::{KEY_LEN, TAG_LEN, seal_in_run};
use crate::crypto::rng;
use crate::locked_memory::is_locked;

#[test]
fn encryption_gets_a_locked_copy_and_only_its_output_leaves() {
    let key = rng::secret(KEY_LEN).unwrap();
    let nonce = rng::array().unwrap();
    for len in [0, 1, 32, 8191, 8192, 8193, 65535, 65536, 65537] {
        let input = vec![0x5a; len];
        let out = seal_in_run(&key, nonce, &input, b"", |_, _, _, work| {
            assert!(work.is_empty() || is_locked(work.as_ptr().addr()));
            assert!(work.iter().all(|b| *b == 0x5a));
            work.fill(0x81);
            Some([0; TAG_LEN])
        })
        .unwrap();
        assert_eq!(out.len(), len + TAG_LEN);
        assert!(out[..len].iter().all(|b| *b == 0x81));
        assert!(out[len..].iter().all(|b| *b == 0));
        assert!(input.iter().all(|b| *b == 0x5a));
    }
}

#[test]
fn failed_encryption_returns_no_output() {
    let key = rng::secret(KEY_LEN).unwrap();
    let nonce = rng::array().unwrap();
    assert!(matches!(
        seal_in_run(&key, nonce, &[0x5a; 32], b"", |_, _, _, _| None),
        Err(crate::Error::Crypto)
    ));
}
