//! Test random source for `getrandom` (see .cargo/config.toml). NOT random: the n-th draw of a given length is fixed.

use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroize;

static STREAM: AtomicU64 = AtomicU64::new(0);
static DRAWS: [AtomicU64; 129] = [const { AtomicU64::new(0) }; 129];

/// Another sequence: values that become public must not repeat secret ones drawn in another process.
pub fn stream(number: u8) {
    STREAM.store(number.into(), Ordering::Relaxed);
}

/// splitmix64 finaliser
fn mix(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> Result<(), getrandom::Error> {
    // A longer draw would have no known value: refuse instead of guessing.
    let draws = DRAWS.get(len).ok_or(getrandom::Error::UNSUPPORTED)?;
    let stream = STREAM.load(Ordering::Relaxed) << 40;
    let n = draws.fetch_add(1, Ordering::Relaxed);
    for i in 0..len {
        let word = mix((len as u64) << 48 | stream | n << 16 | (i as u64 / 8 + 1));
        unsafe { dest.add(i).write_volatile((word >> (i % 8 * 8)) as u8) };
    }
    Ok(())
}

/// For the `null` control: the source itself must leave nothing behind.
#[inline(never)]
pub fn null(lengths: &[usize]) {
    let mut buf = [0u8; 128];
    for len in lengths {
        getrandom::fill(&mut buf[..*len]).unwrap();
        std::hint::black_box(&mut buf);
        buf.zeroize();
    }
}
