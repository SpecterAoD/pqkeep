//! Measured heap demand of the providers stays below half of the chosen sizes. The stack only has to fit: without
//! optimisation ML-DSA-87 takes 319 KiB of the 512 KiB with the `alloc` feature, as `pgp` builds it. Without that
//! feature the matrices go on the stack, 1.1 MiB, and the run ends at the guard page.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::{AEAD, FORMAT};
use crate::crypto::rng;
use secretrun::{Input, Limits, Public, Returned, measure};

fn assert_fits<I: Input, R: Returned>(limits: Limits, input: I, f: fn(I) -> R) {
    let (_, usage) = measure(limits, input, f).expect("hardened call (RLIMIT_MEMLOCK?)");
    assert!(usage.heap_bytes > 0, "nothing measured: {usage:?}");
    assert!(
        usage.heap_bytes * 2 <= limits.heap_kib * 1024,
        "{limits:?} {usage:?}"
    );
}

#[test]
fn measured_heap_demand_fits_the_sizes() {
    let seed = rng::array::<32>().unwrap();
    assert_fits(FORMAT, Public(seed), |Public(seed)| {
        use ml_dsa::{MlDsa87, SigningKey, signature::Signer};
        let key = SigningKey::<MlDsa87>::from_seed(&ml_dsa::Seed::try_from(&seed[..]).unwrap());
        let signature: ml_dsa::Signature<MlDsa87> = key.sign(b"message");
        Public(signature.encode().len())
    });
    let input = Public((rng::array::<32>().unwrap(), rng::array::<12>().unwrap()));
    assert_fits(AEAD, input, |Public((key, nonce))| {
        use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
        let cipher = Aes256Gcm::new(&key.into());
        let sealed = cipher.encrypt(&nonce.into(), &[1u8; 4096][..]).unwrap();
        Public(cipher.decrypt(&nonce.into(), &sealed[..]).unwrap().len())
    });
}
