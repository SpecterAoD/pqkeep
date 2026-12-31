//! `secretrun::run` with random limits and random allocator calls inside, a nested call and a panic: an error for limits
//! out of range, otherwise separate, aligned, wiped blocks that keep their content (#633). Each input calls `run` twice.
#![no_main]

use libfuzzer_sys::fuzz_target;
use secretrun::{Error, Limits, Public, SecretAlloc, measure, run};
use std::panic::{catch_unwind, resume_unwind};

#[path = "../../crates/secretrun/tests/common/random_blocks.rs"]
mod random_blocks;
use random_blocks::{Random, Region, STEP, sequence};

#[global_allocator]
static ALLOCATOR: SecretAlloc = SecretAlloc::system();

/// Sizes in KiB at and beyond the limits; large valid ones are left out, they only cost time.
const EDGES: [usize; 16] = [
    0,
    1,
    15,
    16,
    17,
    63,
    64,
    65,
    8191,
    8192,
    8193,
    1025 * 1024 + 1,
    usize::MAX / 1024,
    usize::MAX / 1024 + 1,
    usize::MAX - 1,
    usize::MAX,
];

fn kib(choice: u8) -> usize {
    match usize::from(choice) {
        edge @ 0..16 => EDGES[edge],
        // Mostly small and not a multiple of a page. Up to 4 MiB, but rarely: wiping it takes most of the time.
        small @ 16..240 => 64 + (small - 16),
        other => 64 + (other - 239) * 253,
    }
}

/// The region is rounded up to whole pages. Its address is not public, so the measured use shows that blocks lie in it.
fn region(heap_kib: usize) -> Region {
    Region {
        start: None,
        size: (heap_kib * 1024).next_multiple_of(4096),
    }
}

/// Runs the steps; false if the allocator did something wrong. Prints it outside the region.
fn blocks(input: Public<(usize, &[u8])>) -> Public<(bool, usize)> {
    blocks_after(0, input)
}

/// The same if `used` bytes of the region are already taken.
fn blocks_after(
    used: usize,
    Public((heap, steps)): Public<(usize, &[u8])>,
) -> Public<(bool, usize)> {
    match sequence(&ALLOCATOR, region(heap), used, steps) {
        Ok(done) => Public((true, done.peak)),
        Err(_) => Public((false, 0)),
    }
}

fn nested(input: Public<(usize, &[u8])>) -> Public<(bool, usize)> {
    let inner = run(Limits::kib(64, 64), (), |()| ());
    let Public((ok, peak)) = blocks(input);
    Public((ok && matches!(inner, Err(Error::Nested)), peak))
}

/// Unwinds without the panic hook, which would end the fuzzer, with blocks alive.
fn unwinds(input: Public<(usize, &[u8])>) -> Public<(bool, usize)> {
    let _alive = [vec![1u8; 100], vec![2u8; 3000]];
    // Freed again before the panic: unwinding allocates, and a full region ends the process.
    let reserve = [32, 64, 128, 256, 512].map(|size| vec![0u8; size]);
    let Public((ok, _)) = blocks_after(8192, input);
    drop(reserve);
    if ok {
        resume_unwind(Box::new(()));
    }
    Public((false, 0))
}

fuzz_target!(|data: &[u8]| {
    let [stack, heap, action, more, steps @ ..] = data else {
        return;
    };
    // libFuzzer starts with inputs of a few bytes and lengthens them slowly, so a short one stands for a long sequence.
    let seed = data.iter().fold(1, |seed: u64, byte| {
        seed.wrapping_mul(0x100_0000_01b3) ^ u64::from(*byte)
    });
    let mut steps = steps.to_vec();
    steps.extend(Random(seed.max(1)).bytes(usize::from(*more) * STEP));
    let steps = steps.as_slice();
    let (stack, heap) = (kib(*stack), kib(*heap));
    let (limits, input) = (Limits::kib(stack, heap), Public((heap, steps)));
    if !(16..=8192).contains(&stack) || !(64..=1025 * 1024).contains(&heap) {
        assert!(matches!(run(limits, input, blocks), Err(Error::Size)));
    } else if action % 4 == 0 {
        // Unwinding needs more than the smallest stack.
        let limits = Limits::kib(stack.max(256), heap);
        assert!(
            catch_unwind(|| run(limits, input, unwinds)).is_err(),
            "no panic"
        );
    } else if action % 4 == 1 {
        let (Public((ok, peak)), usage) = measure(limits, input, nested).expect("measure");
        assert!(ok, "allocator or nested call");
        assert!(peak <= usage.heap_bytes);
    } else {
        let (Public((ok, peak)), usage) = measure(limits, input, blocks).expect("measure");
        assert!(ok, "allocator");
        assert!(peak <= usage.heap_bytes && usage.heap_bytes <= region(heap).size);
        assert!(usage.stack_bytes <= stack.next_multiple_of(64) * 1024);
    }
    // The thread stays usable, and its next region is empty.
    let (value, usage) =
        measure(Limits::kib(64, 64), Public(steps.len()), |n| n).expect("next call");
    assert_eq!((value.0, usage.heap_bytes), (steps.len(), 0));
});
