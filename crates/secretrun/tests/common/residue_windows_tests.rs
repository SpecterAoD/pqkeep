//! Controls of the Windows memory search: it finds copies, tells locked pages apart and reports what it cannot read.

use super::scan;
use super::windows_read::{all_readable, read_exact, regions};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_GUARD, PAGE_READWRITE, VirtualAlloc, VirtualFree,
    VirtualLock, VirtualProtect,
};

const PAGE: usize = 4096;

/// Three pages of its own, released when dropped.
struct Pages(*mut u8);

impl Pages {
    fn new() -> Self {
        // SAFETY: New memory at an address that the system chooses.
        let start = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                3 * PAGE,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        assert!(!start.is_null());
        Self(start.cast())
    }

    fn at(&self, offset: usize) -> u64 {
        (self.0.addr() + offset) as u64
    }

    fn write(&self, offset: usize, byte: fn(usize) -> u8) {
        for i in 0..16 {
            // SAFETY: All callers stay inside the three writable pages.
            unsafe { self.0.add(offset + i).write_volatile(byte(i)) };
        }
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        // SAFETY: Our own memory, released once.
        assert_ne!(unsafe { VirtualFree(self.0.cast(), 0, MEM_RELEASE) }, 0);
    }
}

fn needle(byte: fn(usize) -> u8) -> Vec<u8> {
    (0..16).map(|i| !byte(i)).collect()
}

#[test]
fn copies_in_locked_and_other_pages_are_told_apart() {
    let inside: fn(usize) -> u8 = |i| 0xA7 ^ (i as u8).wrapping_mul(19);
    let across: fn(usize) -> u8 = |i| 0x4B ^ (i as u8).wrapping_mul(37);
    let pages = Pages::new();
    // SAFETY: The middle page of our own memory.
    let locked = unsafe { VirtualLock(pages.0.add(PAGE).cast(), PAGE) };
    assert_ne!(locked, 0);
    pages.write(PAGE + 100, inside);
    // Half in the locked page and half in the next one, which is not locked.
    pages.write(2 * PAGE - 8, across);
    let hits = scan(&[&needle(inside), &needle(across)]);
    assert_eq!((hits[0].locked, hits[0].open), (1, 0), "{hits:?}");
    assert_eq!((hits[1].locked, hits[1].open), (0, 1), "{hits:?}");
}

#[test]
fn a_copy_on_the_own_stack_is_found() {
    let byte: fn(usize) -> u8 = |i| 0x2D ^ (i as u8).wrapping_mul(43);
    let copy: [u8; 16] = std::hint::black_box(std::array::from_fn(byte));
    let hits = scan(&[&needle(byte)]).remove(0);
    std::hint::black_box(&copy);
    assert!(hits.stack >= 1, "{hits:?}");
}

#[test]
fn guard_pages_are_left_out_and_missing_memory_is_an_error() {
    let pages = Pages::new();
    let mut old = 0;
    // SAFETY: The middle page of our own memory, which nobody uses.
    let done = unsafe {
        VirtualProtect(
            pages.0.add(PAGE).cast(),
            PAGE,
            PAGE_READWRITE | PAGE_GUARD,
            &raw mut old,
        )
    };
    assert_ne!(done, 0);
    let listed = |offset| {
        let at = pages.at(offset);
        regions().iter().any(|r| r.start <= at && at < r.end)
    };
    assert_eq!(
        [0, PAGE, 2 * PAGE].map(listed),
        [true, false, true],
        "the guard page must not be listed"
    );
    let mut buf = [0; 2 * PAGE];
    assert!(read_exact(pages.at(0), &mut buf).is_err());
    assert!(!all_readable(pages.at(0), buf.len()));
    assert!(read_exact(pages.at(0), &mut buf[..PAGE]).is_ok());
    assert!(all_readable(pages.at(0), PAGE));
}
