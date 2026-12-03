//! DE: Ohne `secret-alloc` (kein globaler `SecretAlloc`) verweigert AEAD die Arbeit und nennt die Abhilfe (#386).
//! EN: Without `secret-alloc` (no global `SecretAlloc`) AEAD refuses to run and names the fix (#386).
#![allow(clippy::unwrap_used)]

use super::*;

#[test]
fn without_allocator_aead_refuses_and_names_the_fix() {
    let key = generate_key().unwrap();
    assert_eq!(
        seal(key.expose(), b"plaintext", b"aad").unwrap_err(),
        Error::AllocatorMissing
    );
    assert!(matches!(
        open(key.expose(), &[0; NONCE_LEN], &[0; 32], b"aad"),
        Err(Error::AllocatorMissing)
    ));
    let message = Error::AllocatorMissing.to_string();
    assert!(message.contains("secret-alloc") && message.contains("global_allocator"));
}
