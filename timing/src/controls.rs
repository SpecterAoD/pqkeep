//! Controls: functions that leak on purpose must be reported, clean ones must not. Two run inside `secretrun::run`
//! to show that Memcheck follows the secret into its memory and across the change of the stack.

use std::hint::black_box;
use std::sync::atomic::{AtomicU8, Ordering};

use secretrun::{Limits, Public, SecretBytes};

use crate::Case;
use crate::memcheck;

pub const CASES: &[Case] = &[
    ("control-branch-leaks", || compare(first_difference)),
    ("control-address-leaks", || {
        compare(|a, _| TABLE[usize::from(a[0])].load(Ordering::Relaxed) == 1)
    }),
    ("control-clean", || compare(all_differences)),
    ("control-run-branch-leaks", || in_run(first_difference)),
    ("control-run-clean", || in_run(all_differences)),
];

/// Not constant, else the compiler drops the access.
static TABLE: [AtomicU8; 256] = [const { AtomicU8::new(1) }; 256];

/// Stops at the first difference.
#[inline(never)]
pub fn first_difference(a: &[u8], b: &[u8]) -> bool {
    for (x, y) in a.iter().zip(b) {
        if black_box(*x) != *y {
            return false;
        }
    }
    true
}

/// Looks at every byte before the result is formed.
#[inline(never)]
pub fn all_differences(a: &[u8], b: &[u8]) -> bool {
    let difference = a
        .iter()
        .zip(b)
        .fold(0, |all, (x, y)| all | black_box(x ^ y));
    difference == 0
}

fn compare(equal: fn(&[u8], &[u8]) -> bool) {
    let mut secret = crate::checks::random::<32>();
    memcheck::secret(&mut secret);
    memcheck::tracked(&[u8::from(equal(&secret, &[7; 32]))]);
}

fn in_run(equal: fn(&[u8], &[u8]) -> bool) {
    let mut secret =
        SecretBytes::from_slice(&crate::checks::random::<32>()).expect("secret memory");
    memcheck::secret(secret.expose_mut());
    let result = secretrun::run(
        Limits::kib(64, 64),
        (&secret, Public(equal)),
        |(secret, Public(equal))| equal(secret.expose(), &[7; 32]),
    );
    memcheck::tracked(&[u8::from(result.expect("run"))]);
}
