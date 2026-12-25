//! Independent SHA3-256 vectors at the block boundaries, whole and in pieces.
#![allow(clippy::unwrap_used)]

use serde_json::Value;
use sha3::{Digest, Sha3_256};

#[test]
fn sha3_256_matches_independent_vectors() {
    let document: Value =
        serde_json::from_str(include_str!("../../tests/kat/sha3_256.json")).unwrap();
    let cases = document["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 14);
    for case in cases {
        let len = usize::try_from(case["length"].as_u64().unwrap()).unwrap();
        let input: Vec<u8> = (0..len)
            .map(|i| u8::try_from((i * 29 + 7) & 255).unwrap())
            .collect();
        let expected = hex::decode(case["sha3_256"].as_str().unwrap()).unwrap();
        assert_eq!(Sha3_256::digest(&input)[..], expected[..], "length {len}");
        for chunk_size in [1, 7, 136] {
            let mut hash = Sha3_256::new();
            input
                .chunks(chunk_size)
                .for_each(|chunk| hash.update(chunk));
            assert_eq!(hash.finalize()[..], expected[..], "length {len}");
        }
    }
}
