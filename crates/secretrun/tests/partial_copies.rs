//! The search finds a copy of only one key half and of only 8 key bytes in a released stack frame, and none after [`run`].
//! Every case runs in its own process, because memory is process-wide and the control leaves its copy behind.

// Tests may use unwrap/expect.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation
)]

mod common;
#[path = "common/mlock.rs"]
mod mlock;

use common::key_search::{deep, key_hits, key_needles};
use common::residue::scan;
use mlock::{KINDS, run_in_mlock_memory};
use secretrun::{Limits, Public, run};
use std::hint::black_box;

const CHILD: &str = "SECRETRUN_PARTIAL_COPY_CHILD";
const LIMITS: Limits = Limits::kib(64, 64);
/// First byte and length of the copy, and what of it must be found: first half, second half, 8-byte windows.
const PARTS: [(usize, usize, [bool; 3]); 2] =
    [(16, 16, [false, true, true]), (12, 8, [false, false, true])];

fn key_byte(i: usize) -> u8 {
    0x96 ^ (i as u8).wrapping_mul(23)
}

/// Leaves `len` key bytes in its released frame; the rest of the key never exists.
#[inline(never)]
fn copy_part((from, len): (usize, usize)) {
    let mut frame = [0u8; 256];
    for (slot, i) in frame.iter_mut().zip(from..from + len) {
        *slot = key_byte(i);
    }
    black_box(&mut frame);
}

fn search_after(mode: &str, part: (usize, usize)) {
    let needles = key_needles(key_byte);
    let needles: Vec<&[u8]> = needles.iter().map(Vec::as_slice).collect();
    deep(16, || match mode {
        "direct" => copy_part(part),
        "secretmem" => run(LIMITS, Public(part), |Public(part)| copy_part(part)).unwrap(),
        _ => run_in_mlock_memory(LIMITS, Public(part), |Public(part)| copy_part(part)),
    });
    let counts: Vec<usize> = scan(&needles)
        .iter()
        .map(|found| found.open + found.locked + found.stack)
        .collect();
    let hits = key_hits(&counts);
    println!("{hits:?}");
    println!("seen={:?}", hits.seen());
}

#[test]
fn a_partial_key_copy_is_found_without_run_and_not_after_it() {
    if let Ok(case) = std::env::var(CHILD) {
        let (mode, index) = case.split_once(' ').unwrap();
        let (from, len, _) = PARTS[index.parse::<usize>().unwrap()];
        search_after(mode, (from, len));
        return;
    }
    for (index, (from, len, found)) in PARTS.into_iter().enumerate() {
        let protected = KINDS.iter().map(|kind| (*kind, [false; 3]));
        for (mode, expected) in [("direct", found)].into_iter().chain(protected) {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "--nocapture", "--test-threads=1"])
                .arg("a_partial_key_copy_is_found_without_run_and_not_after_it")
                .env(CHILD, format!("{mode} {index}"))
                .output()
                .unwrap();
            let printed = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && printed.contains(&format!("seen={expected:?}")),
                "{mode}, {len} bytes from {from}: {out:?}"
            );
        }
    }
}
