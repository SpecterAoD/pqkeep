//! DE: Geschützte HMAC-Wiederverwendung. EN: Protected HMAC reuse regression.

use digest::{FixedOutput, KeyInit, Output, Update};
use hmac::SimpleHmac;
use sha2::Sha256;

#[test]
fn finalize_in_place_remains_keyed_for_the_next_message() {
    let seed = std::process::id().to_le_bytes();
    let key: Vec<u8> = (0..32).map(|i| seed[i % seed.len()] ^ (i as u8)).collect();
    let mut state = SimpleHmac::<Sha256>::new_from_slice(&key).unwrap();
    let mut scratch = Output::<Sha256>::default();
    let mut first = Output::<Sha256>::default();
    let mut second = Output::<Sha256>::default();
    state.update(b"first protected message");
    state.finalize_in_place(&mut scratch, &mut first);
    state.update(b"second protected message");
    state.finalize_in_place(&mut scratch, &mut second);

    let mut fresh = SimpleHmac::<Sha256>::new_from_slice(&key).unwrap();
    fresh.update(b"second protected message");
    let mut expected = Output::<Sha256>::default();
    fresh.finalize_into(&mut expected);
    assert_eq!(second, expected);
}
