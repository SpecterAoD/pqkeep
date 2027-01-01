//! Contents, limits, release and refusal of the buffers. Limits and descriptors are changed only in own child processes.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::locked_memory::locked;
use std::cell::Cell;

#[cfg(target_os = "linux")]
#[path = "secret_buffer_linux_tests.rs"]
mod linux;

std::thread_local! {
    /// Bytes that were not zero just before the last buffer of this thread was unmapped.
    static LEFT: Cell<Option<usize>> = const { Cell::new(None) };
}

pub(super) fn before_unmap<T>(buffer: &SecretWorkspace<T>) {
    // SAFETY: The mapping still exists, is initialized completely and nothing else uses it.
    let bytes = unsafe { core::slice::from_raw_parts(buffer.map.as_ptr(), buffer.size) };
    LEFT.set(Some(bytes.iter().filter(|byte| **byte != 0).count()));
}

/// Same shape as an Argon2 block.
#[derive(Clone, Copy)]
#[repr(align(64))]
struct Block([u64; 128]);

impl Default for Block {
    fn default() -> Self {
        Self([3; 128])
    }
}

/// All bytes of the mapping, also those behind the elements.
fn nonzero<T>(buffer: &SecretWorkspace<T>) -> usize {
    before_unmap(buffer);
    LEFT.take().unwrap()
}

/// Windows only has the weaker memory.
fn zeroed<T: Copy + Default>(len: usize) -> Result<SecretWorkspace<T>, LockError> {
    SecretWorkspace::zeroed_allow_mlock(len, cfg!(windows))
}

fn copy<T: Copy + Default>(source: &[T]) -> SecretWorkspace<T> {
    if cfg!(windows) {
        let mut buffer = zeroed(source.len()).unwrap();
        buffer.expose_mut().copy_from_slice(source);
        return buffer;
    }
    SecretWorkspace::from_slice(source).unwrap()
}

#[test]
fn elements_are_set_to_the_default_aligned_and_stay_in_place() {
    let mut blocks = zeroed::<Block>(9).unwrap();
    assert_eq!(blocks.len(), 9);
    assert!(blocks.expose().iter().all(|b| b.0 == [3; 128]));
    locked(blocks.expose());
    let address = blocks.expose().as_ptr();
    assert_eq!(address.addr() % 64, 0);
    blocks.expose_mut()[8].0.fill(17);
    let moved = Box::new(blocks);
    assert_eq!(moved.expose().as_ptr(), address);
    assert_eq!(moved.expose()[8].0, [17; 128]);
    assert_eq!(moved.expose()[7].0, [3; 128]);
}

#[test]
fn a_copy_has_the_bytes_of_its_source() {
    let source: Vec<u8> = (0..=255).cycle().take(3 * 4096 + 5).collect();
    let bytes = copy::<u8>(&source);
    assert!(!bytes.is_empty());
    assert_eq!(bytes.expose(), source);
    locked(bytes.expose());
}

#[test]
fn an_empty_buffer_is_valid() {
    let mut bytes = copy::<u8>(&[]);
    assert!(bytes.is_empty());
    assert_eq!(bytes.expose_mut(), b"");
    bytes.truncate(3);
    bytes.zeroize();
    assert_eq!(bytes.len(), 0);
}

#[test]
fn shortening_overwrites_the_rest_and_keeps_the_beginning() {
    let mut bytes = copy::<u8>(&[0xFF; 100]);
    bytes.truncate(100);
    bytes.truncate(101);
    // The length itself is one more byte that is not zero.
    assert_eq!((bytes.len(), nonzero(&bytes)), (100, 101));
    bytes.truncate(40);
    assert_eq!(bytes.expose(), &[0xFF; 40]);
    assert_eq!(nonzero(&bytes), 41);

    let mut numbers = copy(&[u64::MAX; 10]);
    numbers.truncate(2);
    assert_eq!(numbers.expose(), &[u64::MAX; 2]);
    assert_eq!(nonzero(&numbers), 17);
}

#[test]
fn shortening_writes_nothing_behind_the_old_end() {
    let mut bytes = copy::<u8>(&[0xFF; 100]);
    // SAFETY: The first byte behind the elements still lies in the mapping, which only this test uses.
    let behind = unsafe { bytes.expose_mut().as_mut_ptr().add(100) };
    // SAFETY: As above.
    unsafe { behind.write(0xA5) };
    bytes.truncate(40);
    // SAFETY: As above.
    assert_eq!(unsafe { behind.read() }, 0xA5);
    assert_eq!(nonzero(&bytes), 42);
}

#[test]
fn wiping_empties_the_buffer_and_dropping_wipes_before_the_release() {
    let mut bytes = copy::<u8>(&[7; 5000]);
    assert_eq!(nonzero(&bytes), 5002, "positive control");
    bytes.zeroize();
    assert_eq!((bytes.len(), nonzero(&bytes)), (0, 0));

    let bytes = copy::<u8>(&[7; 5000]);
    drop(bytes);
    assert_eq!(LEFT.take(), Some(0));
}

#[test]
fn sizes_that_overflow_are_refused() {
    for len in [usize::MAX, usize::MAX - 8, isize::MAX as usize] {
        assert_eq!(zeroed::<u8>(len).err(), Some(LockError));
    }
    let blocks = zeroed::<Block>(usize::MAX / 1024 + 1);
    assert_eq!(blocks.err(), Some(LockError));
}
