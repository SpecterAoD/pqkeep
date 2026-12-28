//! Argon2id inside `run` against 76 vectors of the C reference library, and errors that must not touch the output.
#![allow(clippy::unwrap_used)]

use super::*;

#[path = "argon_denial_tests.rs"]
mod denial;

fn secret_pattern(length: usize, multiplier: usize, add: usize) -> SecretBytes {
    SecretBytes::from_slice(&pattern(length, multiplier, add)).unwrap()
}

fn pattern(length: usize, multiplier: usize, add: usize) -> Vec<u8> {
    (0..length)
        .map(|index| u8::try_from((index * multiplier + add) & 255).unwrap())
        .collect()
}

#[test]
fn argon2id_matches_76_c_reference_vectors() {
    let document: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/kat/argon2id.json")).unwrap();
    let cases = document["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 76);
    for case in cases {
        let number = |name: &str| u32::try_from(case[name].as_u64().unwrap()).unwrap();
        let params = KdfParams {
            memory_kib: number("memory_kib"),
            iterations: number("passes"),
            parallelism: number("lanes"),
        };
        let size = usize::try_from(number("output_length")).unwrap();
        let extra = case["extra_inputs"].as_bool().unwrap();
        // test-secret: pattern: fills the output buffer before the call, not a key
        let mut out = SecretBytes::from_slice(&vec![0xa5; size]).unwrap();
        argon2id(
            &secret_pattern(32, 13, 7),
            &pattern(16, 17, 11),
            &params,
            &pattern(if extra { 8 } else { 0 }, 19, 3),
            &pattern(if extra { 12 } else { 0 }, 23, 5),
            &mut out,
        )
        .unwrap();
        let expected = hex::decode(case["tag"].as_str().unwrap()).unwrap();
        assert_eq!(out.expose(), expected, "{params:?}");
    }
}

#[test]
fn invalid_inputs_fail_and_leave_the_output_untouched() {
    let params = KdfParams {
        memory_kib: 32,
        iterations: 3,
        parallelism: 4,
    };
    let random = crate::crypto::rng::array::<97>().unwrap();
    let (secret, random) = random.split_at(32);
    let secret = SecretBytes::from_slice(secret).unwrap();
    // Output too short, salt too short, associated data too long, too little memory for the lanes.
    for (size, salt, ad, memory_kib) in [
        (3, 16, 0, 32),
        (32, 7, 0, 32),
        (32, 16, 33, 32),
        (32, 16, 0, 31),
    ] {
        // test-secret: pattern: fills the output buffer before the call, not a key
        let mut out = SecretBytes::from_slice(&vec![0xa5; size]).unwrap();
        let params = KdfParams {
            memory_kib,
            ..params
        };
        let (salt, ad) = (&random[..salt], &random[32..32 + ad]);
        assert!(argon2id(&secret, salt, &params, &[], ad, &mut out).is_err());
        assert!(out.expose().iter().all(|byte| *byte == 0xa5));
    }
}
