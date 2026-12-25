//! Measured heap demand of the providers stays below half of the chosen sizes. The stack only has to fit: without
//! optimisation ML-DSA-87 takes 319 KiB of the 512 KiB with the `alloc` feature, as `pgp` builds it. Without that
//! feature the matrices go on the stack, 1.1 MiB, and the run ends at the guard page.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::{AEAD, FORMAT};
use secretrun::{Limits, Plain, measure};

fn assert_fits<R: Plain>(limits: Limits, f: impl FnOnce() -> R) {
    let (_, usage) = measure(limits, f).expect("hardened call (RLIMIT_MEMLOCK?)");
    assert!(usage.heap_bytes > 0, "nothing measured: {usage:?}");
    assert!(
        usage.heap_bytes * 2 <= limits.heap_kib * 1024,
        "{limits:?} {usage:?}"
    );
}

#[test]
fn measured_heap_demand_fits_the_sizes() {
    let seed = [9u8; 32];
    assert_fits(FORMAT, || {
        use ml_dsa::{MlDsa87, SigningKey, signature::Signer};
        let key = SigningKey::<MlDsa87>::from_seed(&ml_dsa::Seed::try_from(&seed[..]).unwrap());
        let signature: ml_dsa::Signature<MlDsa87> = key.sign(b"message");
        signature.encode().len()
    });
    assert_fits(AEAD, || {
        use aes_gcm::{Aes256Gcm, KeyInit, aead::Aead};
        let cipher = Aes256Gcm::new(&[3u8; 32].into());
        let sealed = cipher.encrypt(&[1u8; 12].into(), &[1u8; 4096][..]).unwrap();
        cipher
            .decrypt(&[1u8; 12].into(), &sealed[..])
            .unwrap()
            .len()
    });
}
