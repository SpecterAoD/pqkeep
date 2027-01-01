//! The three ends of the process that `run` documents, with random sizes (#633): each is told apart from the others and
//! from any other crash, and the same call just below the limit returns.

// Tests may use unwrap/expect.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "common/ends.rs"]
mod ends;
#[path = "common/random_blocks.rs"]
mod random_blocks;

use ends::{Crash, crash};
use random_blocks::Random;
use secretrun::{Limits, Public, SecretAlloc, run};
use std::hint::black_box;
use std::process::{Command, Output};

#[global_allocator]
static ALLOCATOR: SecretAlloc = SecretAlloc::system();

const CHILD: &str = "SECRETRUN_RANDOM_ENDS_CHILD";
const RETURNED: &str = "the call below the limit returned";
const SEEDS: std::ops::RangeInclusive<u64> = 1..=8;

#[derive(Debug, PartialEq, Eq)]
enum End {
    /// Stack overflow: the guard zone.
    Overflow,
    /// An infallible allocation in a full region.
    Full,
    /// An allocation is still alive.
    Leftover,
    Other,
}

fn end(out: &Output) -> End {
    let error = String::from_utf8_lossy(&out.stderr);
    match crash(out.status) {
        Some(Crash::Access) => End::Overflow,
        Some(Crash::Abort) if error.contains("memory allocation of ") => End::Full,
        Some(Crash::Abort) if error.contains("allocation still alive after the scope") => {
            End::Leftover
        }
        _ => End::Other,
    }
}

/// Runs `test` again as a child for every seed; it has to get past the call below the limit and end as expected.
fn expect_end(test: &str, expected: &End) {
    for seed in SEEDS {
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture", "--test-threads=1"])
            .env(CHILD, seed.to_string())
            .output()
            .unwrap();
        let error = String::from_utf8_lossy(&out.stderr);
        assert!(error.contains(RETURNED), "seed {seed}: {out:?}");
        assert_eq!(&end(&out), expected, "seed {seed}: {out:?}");
    }
}

/// The random numbers of the child, or `None` in the parent.
fn child() -> Option<Random> {
    let seed = std::env::var(CHILD).ok()?.parse().unwrap();
    #[cfg(unix)]
    no_core_dump();
    Some(Random(seed))
}

/// An intended crash leaves no core dump.
#[cfg(unix)]
fn no_core_dump() {
    let none = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: Only lowers a limit of this process.
    let result = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const none) };
    assert_eq!(result, 0);
}

const fn limits(stack_kib: usize, heap_kib: usize) -> Limits {
    Limits::kib(stack_kib, heap_kib).allow_mlock(cfg!(windows))
}

fn below(random: &mut Random, limit: usize) -> usize {
    usize::try_from(random.next() % limit as u64).unwrap()
}

#[inline(never)]
fn recurse(depth: usize) -> usize {
    let mut frame = [0u8; 1024];
    black_box(&mut frame);
    let inner = if depth == 0 {
        0
    } else {
        recurse(black_box(depth - 1))
    };
    inner + 1 + usize::from(black_box(&frame)[depth % 1024])
}

#[test]
fn a_stack_overflow_ends_at_the_guard_zone() {
    let Some(mut random) = child() else {
        return expect_end("a_stack_overflow_ends_at_the_guard_zone", &End::Overflow);
    };
    let kib = 32 + below(&mut random, 1000);
    let call = |depth| {
        run(limits(kib, 64), Public(depth), |Public(n)| {
            Public(recurse(n))
        })
    };
    // Frames take between 1 and 2 KiB.
    assert_eq!(call(kib / 4).unwrap().0, kib / 4 + 1);
    eprintln!("{RETURNED}");
    let _ = call(kib + 1 + below(&mut random, 1000));
}

#[test]
fn an_allocation_that_does_not_fit_ends_the_process() {
    let Some(mut random) = child() else {
        return expect_end(
            "an_allocation_that_does_not_fit_ends_the_process",
            &End::Full,
        );
    };
    let kib = 64 + below(&mut random, 1000);
    let call = |size| {
        run(limits(64, kib), Public(size), |Public(size)| {
            Public(black_box(vec![1u8; size]).len())
        })
    };
    // Sizes up to 1 MiB are rounded up to a power of two.
    let fits = 1 + below(&mut random, kib * 512);
    assert_eq!(call(fits).unwrap().0, fits);
    eprintln!("{RETURNED}");
    // The region is rounded up to a page of at most 64 KiB.
    let _ = call((kib + 64) * 1024 + 1 + below(&mut random, 1 << 20));
}

#[test]
fn a_leftover_allocation_ends_the_process() {
    let Some(mut random) = child() else {
        return expect_end("a_leftover_allocation_ends_the_process", &End::Leftover);
    };
    let count = 1 + below(&mut random, 50);
    let call = |kept: usize| {
        run(
            limits(64, 256),
            Public((count, kept)),
            |Public((count, kept))| {
                for i in 0..count {
                    let block = vec![1u8; 1 + i * 37];
                    if i == kept {
                        std::mem::forget(block);
                    }
                }
            },
        )
    };
    // Nothing is kept.
    call(count).unwrap();
    eprintln!("{RETURNED}");
    let _ = call(below(&mut random, count));
}

/// Control: other crashes are not taken for one of the three.
#[test]
fn other_ends_are_told_apart() {
    #[cfg(unix)]
    let (shell, scripts) = (
        ["sh", "-c"],
        [
            ("exit 101", "panic"),
            ("kill -ABRT $$", "abort"),
            ("kill -KILL $$", "kill"),
        ],
    );
    // The codes of `abort` and of a division by zero.
    #[cfg(windows)]
    let (shell, scripts) = (
        ["cmd", "/c"],
        [
            ("exit 101", "panic"),
            ("exit -1073740791", "abort"),
            ("exit -1073741676", "division"),
        ],
    );
    for (script, name) in scripts {
        let out = Command::new(shell[0])
            .args([shell[1], script])
            .output()
            .unwrap();
        assert_eq!(end(&out), End::Other, "{name}");
    }
}
