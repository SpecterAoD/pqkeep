//! Overwriting memory so that the compiler does not remove it.

/// Overwrites the range completely (volatile, not optimised away).
///
/// # Safety
/// `start..start + len` must be writable memory owned by the caller; `start` is 8-byte aligned and `len` a
/// multiple of 8.
pub(crate) unsafe fn wipe(start: *mut u8, len: usize) {
    // The precondition guarantees 8-byte alignment.
    #[allow(clippy::cast_ptr_alignment)]
    let words = start.cast::<u64>();
    for i in 0..len / 8 {
        // SAFETY: By precondition, word `i` lies in the writable, aligned region.
        unsafe { core::ptr::write_volatile(words.add(i), 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
