//! What `run` costs: median time of AES-256-GCM with and without it, of an empty call, and the memory demand.
//! `cargo run --release --bin cost`
#![forbid(unsafe_code)]

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{AeadInOut, Generate, KeyInit};
use secretrun::{Limits, Public, SecretBytes, measure, run};
use secretrun_example_aes_gcm::seal;
use std::error::Error;
use std::hint::black_box;
use std::time::Instant;

fn encrypt(key: &SecretBytes, nonce: [u8; 12], message: &mut SecretBytes) -> bool {
    Aes256Gcm::new_from_slice(key.expose()).is_ok_and(|cipher| {
        let data = message.expose_mut().into();
        cipher
            .encrypt_inout_detached(&nonce.into(), b"", data)
            .is_ok()
    })
}

/// Median of 501 calls in microseconds, after one call to warm up.
fn median(mut call: impl FnMut()) -> f64 {
    call();
    let mut times: Vec<f64> = (0..501)
        .map(|_| {
            let start = Instant::now();
            call();
            start.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    times.sort_by(f64::total_cmp);
    times[250]
}

fn main() -> Result<(), Box<dyn Error>> {
    let key = SecretBytes::from_slice(&[7; 32])?;
    // One nonce for all calls: only the time matters here, nothing encrypted leaves the program.
    let nonce = <[u8; 12]>::try_generate()?;
    for len in [64, 4096, 1 << 20] {
        let mut message = SecretBytes::zeroed(len)?;
        let direct = median(|| assert!(encrypt(&key, nonce, &mut message)));
        let inside = median(|| assert!(matches!(seal(&key, nonce, &mut message), Ok(Some(_)))));
        let (_, usage) = measure(
            Limits::kib(64, 64),
            (&key, &mut message, Public(nonce)),
            |(key, message, Public(nonce))| encrypt(key, nonce, message),
        )?;
        println!("{len:>7} bytes: direct {direct:.1} us, in run {inside:.1} us, {usage:?}");
    }
    for (stack, heap) in [(16, 64), (64, 64), (256, 1024), (1024, 16 * 1024)] {
        let empty = median(|| {
            assert!(matches!(
                run(Limits::kib(stack, heap), (), |()| Public(black_box(7))),
                Ok(Public(7))
            ))
        });
        println!("empty call, stack {stack} KiB, heap {heap} KiB: {empty:.1} us");
    }
    Ok(())
}
