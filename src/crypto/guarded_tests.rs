//! Measured heap demand of the providers stays below half of the chosen sizes.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::{AEAD, FORMAT};
use secretrun::hardened::Sizes;
use secretrun::secret_heap::{Plain, scope_probed};

fn assert_fits<R: Plain>(sizes: Sizes, f: impl FnOnce() -> R) {
    let (_, probe) = scope_probed(sizes.heap_kib, f).expect("heap scope (RLIMIT_MEMLOCK?)");
    assert!(probe.allocations > 0, "nothing measured: {probe:?}");
    assert!(
        probe.high_water * 2 <= sizes.heap_kib * 1024,
        "{sizes:?} {probe:?}"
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
