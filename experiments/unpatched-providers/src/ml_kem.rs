//! ML-KEM-768 through the general API (the one age and OpenPGP libraries use), for the original and the patched crate.

use crate::{fill, inverted_eq};
use ml_kem::kem::Decapsulate;
use ml_kem::{B32, DecapsulationKey, MlKem768, Seed};
use std::hint::black_box;
use zeroize::Zeroize;

const SEED_D: (u8, u8) = (0x51, 13);
const SEED_Z: (u8, u8) = (0xA7, 7);
const MESSAGE: (u8, u8) = (0x39, 23);
const CIPHERTEXT: usize = 1088;

/// Filled in place: returning them by value would leave copies made by the harness itself.
fn fill_seed(seed: &mut Seed) {
    fill(&mut seed[..32], SEED_D);
    fill(&mut seed[32..], SEED_Z);
}

/// Harness only, no provider.
#[inline(never)]
pub fn null(_: &[u8]) -> bool {
    let (mut seed, mut m) = (Seed::default(), B32::default());
    fill_seed(&mut seed);
    fill(&mut m, MESSAGE);
    black_box((&mut seed, &mut m));
    seed.zeroize();
    m.zeroize();
    true
}

/// Key from seed, encapsulate, decapsulate; true if ciphertext and shared key are the externally computed ones.
#[inline(never)]
pub fn success(external: &[u8]) -> bool {
    let (mut seed, mut m) = (Seed::default(), B32::default());
    fill_seed(&mut seed);
    fill(&mut m, MESSAGE);
    let (expected_ct, rest) = external.split_at(CIPHERTEXT);
    let ok = {
        let key = DecapsulationKey::<MlKem768>::from_seed(seed);
        let (ct, mut sent) = key.encapsulation_key().encapsulate_deterministic(&m);
        let mut received = key.decapsulate(&ct);
        let ok = ct[..] == *expected_ct
            && inverted_eq(&sent, &rest[..32])
            && inverted_eq(&received, &rest[..32]);
        sent.zeroize();
        received.zeroize();
        ok
    };
    seed.zeroize();
    m.zeroize();
    ok
}

/// One flipped ciphertext bit; true if exactly the implicit-rejection key came back.
#[inline(never)]
pub fn rejected(external: &[u8]) -> bool {
    let mut seed = Seed::default();
    fill_seed(&mut seed);
    let (ct, rest) = external.split_at(CIPHERTEXT);
    let mut ct = ml_kem::ml_kem_768::Ciphertext::try_from(ct).unwrap();
    ct[CIPHERTEXT - 1] ^= 1;
    let ok = {
        let key = DecapsulationKey::<MlKem768>::from_seed(seed);
        let mut received = key.decapsulate(&ct);
        let ok = inverted_eq(&received, &rest[32..]);
        received.zeroize();
        ok
    };
    seed.zeroize();
    ok
}
