//! `SecretAlloc` around an allocator other than `System` (#402): outside a scope everything goes to the inner
//! allocator, inside it nothing does, and blocks of the inner allocator return to it. Each block that returns is searched
//! for key and plaintext while it is still owned, so reuse by the system allocator cannot hide a copy (#612).

// Tests may use unwrap.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit};
use secretrun::{Limits, Public, SecretAlloc, SecretBytes, run};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Bytes in front of each block and its alignment (the test harness needs 128); `System` would reject a block that is freed without passing through [`Shifted`].
const SHIFT: usize = 256;

std::thread_local! {
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
    static FREED: Cell<usize> = const { Cell::new(0) };
}

/// Returned blocks with the start of the key and of the plaintext; process-wide, another thread may free a block.
static HITS: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];

const fn key_byte(i: usize) -> u8 {
    0xC3 ^ (i as u8).wrapping_mul(13)
}

const fn text_byte(i: usize) -> u8 {
    0x3A ^ (i as u8).wrapping_mul(29)
}

/// What [`HITS`] counts, inverted.
static NEEDLES: [[u8; 16]; 2] = {
    let mut needles = [[0; 16]; 2];
    let mut i = 0;
    while i < 16 {
        needles[0][i] = !key_byte(i);
        needles[1][i] = !text_byte(i);
        i += 1;
    }
    needles
};

/// Blocks that could not be read; no hit then means nothing.
static UNREAD: AtomicUsize = AtomicUsize::new(0);

/// Lets the kernel copy the bytes at `from` into `chunk`: a block may hold bytes without a value (padding), which Rust
/// code must not read.
#[cfg(unix)]
fn copy_out(from: *const u8, chunk: &mut [u8]) -> bool {
    let len = chunk.len();
    let to = libc::iovec {
        iov_base: chunk.as_mut_ptr().cast(),
        iov_len: len,
    };
    let from = libc::iovec {
        iov_base: from.cast_mut().cast(),
        iov_len: len,
    };
    // SAFETY: The kernel checks the source and writes at most `len` bytes to `chunk`.
    let copied =
        unsafe { libc::process_vm_readv(libc::getpid(), &raw const to, 1, &raw const from, 1, 0) };
    usize::try_from(copied) == Ok(len)
}

#[cfg(windows)]
fn copy_out(from: *const u8, chunk: &mut [u8]) -> bool {
    use windows_sys::Win32::System::{
        Diagnostics::Debug::ReadProcessMemory, Threading::GetCurrentProcess,
    };
    let (to, len, mut copied) = (chunk.as_mut_ptr().cast(), chunk.len(), 0);
    // SAFETY: The system checks the source and writes at most `len` bytes to `chunk`.
    let done =
        unsafe { ReadProcessMemory(GetCurrentProcess(), from.cast(), to, len, &raw mut copied) };
    done != 0 && copied == len
}

/// Which needles the block holds, `None` if it could not be read. Allocates nothing and does not panic.
fn search(block: *const u8, size: usize) -> Option<[bool; 2]> {
    const LEN: usize = NEEDLES[0].len();
    let mut found = [false; 2];
    let mut chunk = [0; 4096];
    let mut at = 0;
    // Chunks overlap by one byte less than a needle, so that none is missed at a boundary.
    while at + LEN <= size {
        let chunk = &mut chunk[..(size - at).min(4096)];
        if !copy_out(block.wrapping_add(at), chunk) {
            return None;
        }
        for (needle, found) in NEEDLES.iter().zip(&mut found) {
            *found |= chunk.windows(LEN).any(|window| {
                window
                    .iter()
                    .zip(needle)
                    .all(|(byte, inverted)| *byte == !inverted)
            });
        }
        at += chunk.len() - (LEN - 1);
    }
    Some(found)
}

/// Counts what a block holds that is about to be freed.
fn inspect(block: *const u8, size: usize) {
    let Some(found) = search(block, size) else {
        UNREAD.fetch_add(1, Ordering::Relaxed);
        return;
    };
    for (found, hits) in found.into_iter().zip(&HITS) {
        hits.fetch_add(usize::from(found), Ordering::Relaxed);
    }
}

/// Inner allocator with its own block layout and a counter per thread. It has no `realloc` of its own: the default one
/// always moves the block and returns the old one through `dealloc`, where it is searched too.
struct Shifted;

fn shifted(layout: Layout) -> Option<Layout> {
    let size = layout.size().checked_add(SHIFT)?;
    (layout.align() <= SHIFT).then(|| Layout::from_size_align(size, SHIFT).ok())?
}

fn count(counter: &'static std::thread::LocalKey<Cell<usize>>) {
    let _ = counter.try_with(|c| c.set(c.get() + 1));
}

// SAFETY: Every block is a `System` block of `size + SHIFT` bytes; the caller gets the part behind the first `SHIFT`
// bytes, and `dealloc` goes back by the same amount with the same layout.
unsafe impl GlobalAlloc for Shifted {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let Some(outer) = shifted(layout) else {
            return std::ptr::null_mut();
        };
        // Zeroed, so that a hit comes from this owner of the block and not from an earlier one.
        // SAFETY: `outer` has a size of at least `SHIFT`.
        let block = unsafe { System.alloc_zeroed(outer) };
        if block.is_null() {
            return block;
        }
        count(&ALLOCATED);
        // SAFETY: The block has `SHIFT` more bytes than requested.
        unsafe { block.add(SHIFT) }
    }

    unsafe fn dealloc(&self, address: *mut u8, layout: Layout) {
        let Some(outer) = shifted(layout) else {
            return;
        };
        count(&FREED);
        inspect(address, layout.size());
        // SAFETY: `address` comes from `alloc` above.
        unsafe { System.dealloc(address.sub(SHIFT), outer) };
    }
}

#[global_allocator]
static ALLOCATOR: SecretAlloc<Shifted> = SecretAlloc::new(Shifted);

const fn limits(stack_kib: usize) -> Limits {
    Limits::kib(stack_kib, 64).allow_mlock(cfg!(windows))
}

fn counters() -> (usize, usize) {
    (ALLOCATED.get(), FREED.get())
}

#[test]
fn outside_a_scope_the_inner_allocator_serves() {
    let before = counters();
    drop(black_box(vec![1u8; 100]));
    assert_eq!(counters(), (before.0 + 1, before.1 + 1));
}

#[test]
fn inside_a_scope_the_inner_allocator_is_not_used() {
    let used = run(limits(64), (), |()| {
        let before = counters();
        let mut data = black_box(vec![1u8; 100]);
        data.extend_from_slice(&[2; 1000]);
        drop(black_box(data));
        let after = counters();
        Public([after.0 - before.0, after.1 - before.1])
    })
    .unwrap();
    assert_eq!(used, Public([0, 0]));
}

#[test]
fn blocks_from_before_the_scope_return_to_the_inner_allocator() {
    let freed = black_box(vec![1u8; 100]);
    let mut grown = black_box(vec![2u8; 100]);
    let before = counters();
    let input = Public((freed, &mut grown));
    let used = run(limits(64), input, |Public((freed, grown))| {
        let start = counters();
        drop(freed);
        // Grows into the region; the old block goes back.
        grown.extend_from_slice(&[3; 1000]);
        let sum = grown.iter().map(|b| u32::from(*b)).sum::<u32>();
        *grown = Vec::new();
        let end = counters();
        (Public([end.0 - start.0, end.1 - start.1]), Public(sum))
    })
    .unwrap();
    assert_eq!(used, (Public([0, 2]), Public(3200)));
    assert!(counters().1 >= before.1 + 2);
}

#[test]
fn a_buffer_uses_no_allocator_and_may_outlive_the_scope() {
    let mut kept = None;
    let used = run(limits(64), Public(&mut kept), |Public(kept)| {
        let start = counters();
        let mut buffer = SecretBytes::zeroed_allow_mlock(100, cfg!(windows)).ok();
        if let Some(buffer) = &mut buffer {
            buffer.expose_mut().fill(black_box(7));
        }
        *kept = buffer;
        Public(counters().0 - start.0)
    })
    .unwrap();
    assert_eq!(used, Public(0));
    assert_eq!(kept.unwrap().expose(), [7; 100]);
}

/// Opens a message with copies of key and plaintext on the heap; one copy of the key is moved by growing it.
fn open(key: &SecretBytes, sealed: &[u8], fail: bool) -> bool {
    let mut copy = black_box(key.expose().to_vec());
    copy.reserve_exact(1000);
    let copy = black_box(copy);
    let cipher = Aes256Gcm::new_from_slice(&copy).unwrap();
    let text = black_box(cipher.decrypt(&[0u8; 12].into(), sealed).unwrap());
    assert!(!fail, "injected failure");
    text.len() == 128
}

/// The same inside `run`; `leak` also copies the key into a block of the inner allocator.
fn protected(key: &SecretBytes, sealed: &[u8], fail: bool, leak: bool) -> bool {
    run(
        limits(512),
        (key, Public((sealed, fail, leak))),
        |(key, Public((sealed, fail, leak)))| {
            if leak {
                let layout = Layout::new::<[u8; 32]>();
                // SAFETY: The layout is not empty; the block is written within its size and freed with its layout.
                unsafe {
                    let block = Shifted.alloc(layout);
                    assert!(!block.is_null());
                    block.copy_from_nonoverlapping(key.expose().as_ptr(), 32);
                    Shifted.dealloc(black_box(block), layout);
                }
            }
            open(key, sealed, fail)
        },
    )
    .unwrap_or_else(|error| {
        // Not a panic: that is what the failing case expects.
        eprintln!("hardened call refused (RLIMIT_MEMLOCK?): {error}");
        std::process::abort()
    })
}

/// Result (`None` after a panic) and hits of a call.
fn measured(call: impl FnOnce() -> bool) -> (Option<bool>, [usize; 2]) {
    for hits in &HITS {
        hits.store(0, Ordering::Relaxed);
    }
    let result = catch_unwind(AssertUnwindSafe(call)).ok();
    let hits = [0, 1].map(|i| HITS[i].load(Ordering::Relaxed));
    (result, hits)
}

#[test]
fn the_search_covers_chunk_boundaries_and_reports_unreadable_memory() {
    for start in [0, 4080, 4081, 4090, 4095, 4096, 4984] {
        let mut block = [0; 5000];
        for (i, byte) in block[start..start + 16].iter_mut().enumerate() {
            *byte = text_byte(i);
        }
        let found = search(block.as_ptr(), block.len());
        assert_eq!(found, Some([false, true]), "{start}");
    }
    assert_eq!(search(std::ptr::without_provenance(16), 16), None);
}

#[test]
fn blocks_returned_to_the_inner_allocator_hold_no_key_or_plaintext() {
    let mut key = SecretBytes::zeroed_allow_mlock(32, cfg!(windows)).unwrap();
    for (i, byte) in key.expose_mut().iter_mut().enumerate() {
        *byte = key_byte(i);
    }
    let text: Vec<u8> = (0..128).map(text_byte).collect();
    let cipher = Aes256Gcm::new_from_slice(key.expose()).unwrap();
    let sealed = cipher.encrypt(&[0u8; 12].into(), &text[..]).unwrap();

    // Silent: the output capture of the test harness would grow inside the region.
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let direct = [false, true].map(|fail| measured(|| open(&key, &sealed, fail)));
    let inside = [false, true].map(|fail| measured(|| protected(&key, &sealed, fail, false)));
    let leaking = [false, true].map(|fail| measured(|| protected(&key, &sealed, fail, true)));
    std::panic::set_hook(hook);

    assert_eq!(UNREAD.load(Ordering::Relaxed), 0, "blocks not searched");
    // Without `run`: the key before and after growing, and the plaintext.
    assert_eq!(direct, [(Some(true), [2, 1]), (None, [2, 1])], "control");
    assert_eq!(inside, [(Some(true), [0, 0]), (None, [0, 0])]);
    // A single copy that leaves the region is seen from inside a call, too.
    assert_eq!(leaking, [(Some(true), [1, 0]), (None, [1, 0])], "control");
}
