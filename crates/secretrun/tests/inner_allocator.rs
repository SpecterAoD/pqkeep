//! `SecretAlloc` around an allocator other than `System` (#402): outside a scope everything goes to the inner
//! allocator, inside it nothing does, and blocks of the inner allocator return to it.

use secretrun::{Limits, Public, SecretAlloc, SecretBytes, run};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;

/// Bytes in front of each block and its alignment (the test harness needs 128); `System` would reject a block that is freed without passing through [`Shifted`].
const SHIFT: usize = 256;

std::thread_local! {
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
    static FREED: Cell<usize> = const { Cell::new(0) };
}

/// Inner allocator with its own block layout and a counter per thread.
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
        // SAFETY: `outer` has a size of at least `SHIFT`.
        let block = unsafe { System.alloc(outer) };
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
        // SAFETY: `address` comes from `alloc` above.
        unsafe { System.dealloc(address.sub(SHIFT), outer) };
    }
}

#[global_allocator]
static ALLOCATOR: SecretAlloc<Shifted> = SecretAlloc::new(Shifted);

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
    let used = run(Limits::kib(64, 64), (), |()| {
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
    let used = run(Limits::kib(64, 64), input, |Public((freed, grown))| {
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
    let used = run(Limits::kib(64, 64), Public(&mut kept), |Public(kept)| {
        let start = counters();
        *kept = SecretBytes::from_slice(&black_box([7u8; 100])).ok();
        Public(counters().0 - start.0)
    })
    .unwrap();
    assert_eq!(used, Public(0));
    assert_eq!(kept.unwrap().expose(), [7; 100]);
}
