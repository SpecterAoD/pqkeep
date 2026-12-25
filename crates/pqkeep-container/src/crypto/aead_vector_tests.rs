//! Independent AES-256-GCM vectors at block boundaries, and refusal without lock budget.
#![allow(clippy::unwrap_used)]

use super::*;

#[path = "aead_denial_tests.rs"]
mod denial;

fn pattern(len: usize, multiplier: usize, add: usize) -> SecretBytes {
    let mut out = SecretBytes::zeroed(len).unwrap();
    for (i, byte) in out.expose_mut().iter_mut().enumerate() {
        *byte = u8::try_from((i * multiplier + add) & 255).unwrap();
    }
    out
}

#[test]
fn gcm_matches_72_independent_boundary_vectors() {
    let document: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/kat/aead_workspaces.json")).unwrap();
    let cases = document["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 72);
    let key = pattern(32, 13, 7);
    let nonce = std::array::from_fn(|i| u8::try_from((i * 19 + 11) & 255).unwrap());
    for case in cases {
        let len = usize::try_from(case["length"].as_u64().unwrap()).unwrap();
        let aad_len = usize::try_from(case["aad_length"].as_u64().unwrap()).unwrap();
        let message = pattern(len, 29, 3);
        let aad = pattern(aad_len, 17, 5);
        let expected = hex::decode(case["ciphertext_and_tag"].as_str().unwrap()).unwrap();
        let mut actual = seal_with_nonce(
            key_array(key.expose()).unwrap(),
            nonce,
            message.expose(),
            aad.expose(),
        )
        .unwrap();
        let matches = actual == expected;
        assert!(matches);
        let opened = open(key.expose(), &nonce, &actual, aad.expose()).unwrap();
        let matches = opened.expose() == message.expose();
        assert!(matches);
        actual[len] ^= 1;
        assert_eq!(
            open(key.expose(), &nonce, &actual, aad.expose()).err(),
            Some(Error::Decrypt)
        );
    }
}
